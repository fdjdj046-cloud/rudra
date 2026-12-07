//! Ramdisk-файловая система rudra (RFS2).
//!
//! Каждая запись — полный путь ("/bin/busybox" или "/bin"). Каталог — отдельная
//! запись: старший бит `offset` установлен, данных нет. Префикс файла каталогом
//! не считается. Новый файл можно создать только в существующем каталоге.
//! Запись файла — create-or-replace с bump-аллокацией (старые данные текут).
//!
//! При монтировании недостающие родители уже лежащих в образе файлов
//! достраиваются один раз: старый образ без записей каталогов продолжает
//! грузиться. Дальше `mkdir` / `rmdir` обязательны.
//!
//! Регион живёт в kernel heap (Box утекает), поэтому FS доступна при любом
//! CR3 задач. Все операции под глобальным мьютексом, короткие.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use spin::{Mutex, Once};

const MAGIC: u32 = 0x3253_4652; // "RFS2"
const MAX_FILES: usize = 192;
const NAME_LEN: usize = 64;
const PATH_MAX: usize = 256;
const ENTRY_SIZE: usize = 72; // name[64] + offset u32 + size u32
const TABLE_OFF: usize = 12; // magic + num_files + data_used
const DATA_OFF: usize = 16 * 1024;
pub const DISK_SIZE: usize = 8 * 1024 * 1024;
/// Старший бит offset: запись — каталог, поле size не используется.
const DIR_BIT: u32 = 0x8000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    NoEnt,
    Exist,
    NotDir,
    IsDir,
    NotEmpty,
    NoSpc,
    Inval,
    Perm,
    Io,
    /// Том смонтирован только на чтение (ext4).
    RoFs,
    /// Жёсткая ссылка этому хранилищу не по силам (ramdisk).
    NotSup,
    /// `i_links_count` уже 65535.
    Mlink,
    /// Размер не влезает в поле inode или в предел `TRUNC_CAP`.
    FBig,
    /// Слишком много переходов по символьным ссылкам.
    Loop,
    /// Канонический путь длиннее `PATH_MAX`.
    NameTooLong,
}

/// Что лежит по точному пути, без перехода по ссылке.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Missing,
    Dir,
    Other,
    Symlink(Vec<u8>),
}

/// Дольше этого `truncate` не ставит длину. `read_canon` собирает файл
/// целиком, а грязный образ fd и `pwrite` уже отвергают хвост за 1 МиБ.
pub const TRUNC_CAP: u64 = 1024 * 1024;

/// Базовый образ ramdisk, собранный pack_rfs.py из rootfs при сборке ядра.
static BASE_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rfs.img"));

pub struct RamFs {
    storage: Box<[u8]>,
    /// Режим inode, 0 — значение по умолчанию (0644 у файла, 0755 у каталога).
    /// В образ не входит: слот живёт, пока жива запись.
    modes: [u16; MAX_FILES],
}

static FS: Once<Mutex<RamFs>> = Once::new();

fn rd32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn wr32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Смонтировать ramdisk, скопировав базовый образ (из rootfs, собранный
/// pack_rfs.py на хосте). Вызывать один раз, до запуска задач.
pub fn init() {
    init_from(BASE_IMAGE);
}

pub fn init_from(base_image: &[u8]) {
    let mut storage: Box<[u8]> = vec![0u8; DISK_SIZE].into_boxed_slice();
    let n = base_image.len().min(DISK_SIZE);
    storage[..n].copy_from_slice(&base_image[..n]);
    if rd32(&storage, 0) != MAGIC {
        // Образ битый или пустой — стартуем с чистого диска.
        for b in &mut storage[..] {
            *b = 0;
        }
        wr32(&mut storage, 0, MAGIC);
    }
    let mut ram = RamFs {
        storage,
        modes: [0; MAX_FILES],
    };
    ram.materialize_parents();
    let _ = FS.call_once(|| Mutex::new(ram));
}

/// Родитель канонического пути. У `"/"` и у `"foo"` родитель — `"/"`.
pub fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

fn fs() -> spin::MutexGuard<'static, RamFs> {
    FS.get().expect("fs not mounted").lock()
}

/// Прямой доступ к FS под локом (для linux.rs: is_dir/list_dir/size_of).
pub fn fs_lock() -> spin::MutexGuard<'static, RamFs> {
    fs()
}

impl RamFs {
    fn num_files(&self) -> usize {
        rd32(&self.storage, 4) as usize
    }

    fn data_used(&self) -> usize {
        rd32(&self.storage, 8) as usize
    }

    fn set_num_files(&mut self, n: usize) {
        wr32(&mut self.storage, 4, n as u32);
    }

    fn set_data_used(&mut self, n: usize) {
        wr32(&mut self.storage, 8, n as u32);
    }

    /// Имя записи (пустая строка для удалённых).
    fn entry_name(&self, slot: usize) -> &str {
        let base = TABLE_OFF + slot * ENTRY_SIZE;
        let raw = &self.storage[base..base + NAME_LEN];
        let len = raw.iter().position(|&b| b == 0).unwrap_or(NAME_LEN);
        core::str::from_utf8(&raw[..len]).unwrap_or("")
    }

    /// Слот записи: None, если не найдена.
    fn find_slot(&self, name: &str) -> Option<usize> {
        let count = self.num_files().min(MAX_FILES);
        for i in 0..count {
            let base = TABLE_OFF + i * ENTRY_SIZE;
            if self.storage[base] == 0 {
                continue; // удалённая запись
            }
            if self.entry_name(i) == name {
                return Some(i);
            }
        }
        None
    }

    fn entry(&self, slot: usize) -> (u32, u32) {
        let base = TABLE_OFF + slot * ENTRY_SIZE;
        (rd32(&self.storage, base + NAME_LEN), rd32(&self.storage, base + NAME_LEN + 4))
    }

    fn is_dir_slot(&self, slot: usize) -> bool {
        self.entry(slot).0 & DIR_BIT != 0
    }

    fn set_name(&mut self, slot: usize, name: &str) {
        let base = TABLE_OFF + slot * ENTRY_SIZE;
        for b in &mut self.storage[base..base + NAME_LEN] {
            *b = 0;
        }
        self.storage[base..base + name.len()].copy_from_slice(name.as_bytes());
    }

    fn clear_slot(&mut self, slot: usize) {
        let base = TABLE_OFF + slot * ENTRY_SIZE;
        self.storage[base] = 0;
        self.modes[slot] = 0;
    }

    /// Свободный слот: дырка от удаления или новый в конце таблицы.
    fn alloc_slot(&mut self) -> Result<usize, FsError> {
        let count = self.num_files().min(MAX_FILES);
        for i in 0..count {
            if self.storage[TABLE_OFF + i * ENTRY_SIZE] == 0 {
                return Ok(i);
            }
        }
        if count >= MAX_FILES {
            return Err(FsError::NoSpc);
        }
        self.set_num_files(count + 1);
        Ok(count)
    }

    pub fn parent_ok(&self, name: &str) -> Result<(), FsError> {
        let parent = parent(name);
        if self.is_dir(parent) {
            Ok(())
        } else if self.find_slot(parent).is_some() {
            Err(FsError::NotDir)
        } else {
            Err(FsError::NoEnt)
        }
    }

    pub fn read(&self, name: &str, buf: &mut [u8]) -> isize {
        self.read_at(name, 0, buf)
    }

    /// Прочитать `buf.len()` байт с позиции `offset`.
    pub fn read_at(&self, name: &str, offset: u64, buf: &mut [u8]) -> isize {
        if name.is_empty() || name.len() >= NAME_LEN {
            return -1;
        }
        let slot = match self.find_slot(name) {
            Some(s) => s,
            None => return -1,
        };
        if self.is_dir_slot(slot) {
            return -1;
        }
        let (off, size) = self.entry(slot);
        if offset >= size as u64 {
            return 0;
        }
        let start = DATA_OFF + off as usize + offset as usize;
        let n = ((size as u64 - offset) as usize).min(buf.len());
        buf[..n].copy_from_slice(&self.storage[start..start + n]);
        n as isize
    }

    /// Создать или заменить файл. Возвращает размер или -1.
    pub fn write(&mut self, name: &str, data: &[u8]) -> isize {
        if name.is_empty() || name.len() >= NAME_LEN || name == "/" {
            return -1;
        }
        let slot = match self.find_slot(name) {
            Some(s) if self.is_dir_slot(s) => return -1,
            Some(s) => s,
            None => {
                if self.parent_ok(name).is_err() {
                    return -1;
                }
                match self.alloc_slot() {
                    Ok(s) => s,
                    Err(_) => return -1,
                }
            }
        };
        let used = self.data_used();
        if DATA_OFF + used + data.len() > DISK_SIZE {
            return -1; // не хватает места
        }
        self.set_name(slot, name);
        let base = TABLE_OFF + slot * ENTRY_SIZE;
        let start = DATA_OFF + used;
        self.storage[start..start + data.len()].copy_from_slice(data);
        wr32(&mut self.storage, base + NAME_LEN, used as u32);
        wr32(&mut self.storage, base + NAME_LEN + 4, data.len() as u32);
        self.set_data_used(used + data.len());
        data.len() as isize
    }

    /// Поставить длину. Усечение только прячет хвост полем size: старый
    /// блок остаётся, но рост копирует уже укороченный размер и добивает
    /// нулями, поэтому спрятанные байты не возвращаются. Рост выделяет
    /// новый блок; если он не влезает — `NoSpc`, размер прежний.
    fn truncate_file(&mut self, name: &str, len: usize) -> Result<(), FsError> {
        if name.is_empty() || name.len() >= NAME_LEN {
            return Err(FsError::Inval);
        }
        if name == "/" {
            return Err(FsError::IsDir);
        }
        let slot = self.find_slot(name).ok_or(FsError::NoEnt)?;
        if self.is_dir_slot(slot) {
            return Err(FsError::IsDir);
        }
        let (off, size) = self.entry(slot);
        if size as usize == len {
            return Ok(());
        }
        if len < size as usize {
            let base = TABLE_OFF + slot * ENTRY_SIZE;
            wr32(&mut self.storage, base + NAME_LEN + 4, len as u32);
            return Ok(());
        }
        let used = self.data_used();
        if DATA_OFF.saturating_add(used).saturating_add(len) > DISK_SIZE {
            return Err(FsError::NoSpc);
        }
        let mut data = vec![0u8; len];
        let keep = size as usize;
        if keep > 0 {
            let start = DATA_OFF + off as usize;
            data[..keep].copy_from_slice(&self.storage[start..start + keep]);
        }
        let start = DATA_OFF + used;
        self.storage[start..start + len].copy_from_slice(&data);
        let base = TABLE_OFF + slot * ENTRY_SIZE;
        wr32(&mut self.storage, base + NAME_LEN, used as u32);
        wr32(&mut self.storage, base + NAME_LEN + 4, len as u32);
        self.set_data_used(used + len);
        Ok(())
    }

    /// Дописать нули до `len`. Короче или той же длины файл не ужимается:
    /// байты уже лежат в образе, дыр у ramdisk нет.
    fn fallocate_grow(&mut self, name: &str, len: usize) -> Result<(), FsError> {
        if name.is_empty() || name.len() >= NAME_LEN {
            return Err(FsError::Inval);
        }
        if name == "/" {
            return Err(FsError::IsDir);
        }
        let slot = self.find_slot(name).ok_or(FsError::NoEnt)?;
        if self.is_dir_slot(slot) {
            return Err(FsError::IsDir);
        }
        let (_off, size) = self.entry(slot);
        if len <= size as usize {
            return Ok(());
        }
        self.truncate_file(name, len)
    }

    /// Занулить байты на месте. Размер и старый хвост не меняются: полная
    /// перезапись могла бы не влезть и спрятать прежние данные.
    fn punch_file(&mut self, name: &str, start: u64, end: u64) -> Result<(), FsError> {
        if name.is_empty() || name.len() >= NAME_LEN {
            return Err(FsError::Inval);
        }
        if name == "/" {
            return Err(FsError::IsDir);
        }
        let slot = self.find_slot(name).ok_or(FsError::NoEnt)?;
        if self.is_dir_slot(slot) {
            return Err(FsError::IsDir);
        }
        let (off, size) = self.entry(slot);
        if start >= u64::from(size) || start >= end {
            return Ok(());
        }
        let from = start as usize;
        let to = (end as usize).min(size as usize);
        if from >= to {
            return Ok(());
        }
        let base = DATA_OFF + off as usize + from;
        self.storage[base..base + (to - from)].fill(0);
        Ok(())
    }

    /// Удалить файл. Каталог не трогает.
    pub fn delete(&mut self, name: &str) -> bool {
        self.unlink(name).is_ok()
    }

    /// unlink(2): каталог — ошибка, а не тихое «нет файла».
    pub fn unlink(&mut self, name: &str) -> Result<(), FsError> {
        match self.find_slot(name) {
            Some(slot) if self.is_dir_slot(slot) => Err(FsError::IsDir),
            Some(slot) => {
                self.clear_slot(slot);
                Ok(())
            }
            None => Err(FsError::NoEnt),
        }
    }

    /// Создать каталог. Родитель должен уже существовать.
    pub fn mkdir(&mut self, name: &str) -> Result<(), FsError> {
        if name.is_empty() || name == "/" || name.len() >= NAME_LEN || name.contains('\0') {
            return Err(FsError::Inval);
        }
        if self.find_slot(name).is_some() {
            return Err(FsError::Exist);
        }
        self.parent_ok(name)?;
        let slot = self.alloc_slot()?;
        self.set_name(slot, name);
        let base = TABLE_OFF + slot * ENTRY_SIZE;
        wr32(&mut self.storage, base + NAME_LEN, DIR_BIT);
        wr32(&mut self.storage, base + NAME_LEN + 4, 0);
        self.modes[slot] = 0o040755;
        Ok(())
    }

    /// Режим с типом. У записи из образа, которую не трогал chmod, — 0644 или 0755.
    fn stored_mode(&self, name: &str) -> Option<u32> {
        if name == "/" {
            return Some(0o040755);
        }
        let slot = self.find_slot(name)?;
        let stored = self.modes[slot];
        if stored != 0 {
            return Some(stored as u32);
        }
        if self.is_dir_slot(slot) {
            Some(0o040755)
        } else {
            Some(0o100644)
        }
    }

    /// Меняет биты 07777. Тип файла остаётся.
    fn set_perm(&mut self, name: &str, perm: u16) -> Result<(), FsError> {
        if name == "/" {
            return Err(FsError::Perm);
        }
        let slot = self.find_slot(name).ok_or(FsError::NoEnt)?;
        let typ = if self.modes[slot] & 0xF000 != 0 {
            self.modes[slot] & 0xF000
        } else if self.is_dir_slot(slot) {
            0o040000
        } else {
            0o100000
        };
        self.modes[slot] = typ | (perm & 0o7777);
        Ok(())
    }

    /// Пустой новый файл с заданными битами доступа. Существующий не перезаписывается.
    fn make_file(&mut self, name: &str, perm: u16) -> Result<(), FsError> {
        if name.is_empty() || name == "/" || name.len() >= NAME_LEN || name.contains('\0') {
            return Err(FsError::Inval);
        }
        if let Some(slot) = self.find_slot(name) {
            return Err(if self.is_dir_slot(slot) {
                FsError::IsDir
            } else {
                FsError::Exist
            });
        }
        self.parent_ok(name)?;
        if self.write(name, &[]) < 0 {
            return Err(FsError::NoSpc);
        }
        let slot = self.find_slot(name).ok_or(FsError::Io)?;
        self.modes[slot] = 0o100000 | (perm & 0o777);
        Ok(())
    }

    /// Новая символьная ссылка. Цель — байты файла, тип — `0120777`.
    /// Существующее имя — `Exist`, в том числе если это уже ссылка.
    fn make_symlink(&mut self, name: &str, target: &[u8]) -> Result<(), FsError> {
        if name.is_empty() || name == "/" || name.len() >= NAME_LEN || name.contains('\0') {
            return Err(FsError::Inval);
        }
        let leaf = match name.rfind('/') {
            Some(i) => &name[i + 1..],
            None => name,
        };
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            return Err(FsError::Inval);
        }
        if self.find_slot(name).is_some() {
            return Err(FsError::Exist);
        }
        self.parent_ok(name)?;
        if self.write(name, target) < 0 {
            return Err(FsError::NoSpc);
        }
        let slot = self.find_slot(name).ok_or(FsError::Io)?;
        self.modes[slot] = 0xA1FF;
        Ok(())
    }

    fn mkdir_perm(&mut self, name: &str, perm: u16) -> Result<(), FsError> {
        self.mkdir(name)?;
        self.set_perm(name, perm & 0o777)
    }

    /// Удалить пустой каталог. Корень удалить нельзя.
    pub fn rmdir(&mut self, name: &str) -> Result<(), FsError> {
        if name == "/" {
            return Err(FsError::Perm);
        }
        let slot = match self.find_slot(name) {
            Some(s) if self.is_dir_slot(s) => s,
            Some(_) => return Err(FsError::NotDir),
            None => return Err(FsError::NoEnt),
        };
        if !self.list_dir(name).is_empty() {
            return Err(FsError::NotEmpty);
        }
        self.clear_slot(slot);
        Ok(())
    }

    /// Переименовать файл или каталог вместе с потомками. Данные не копируются.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<(), FsError> {
        if old == new {
            return Ok(());
        }
        if old == "/" || new == "/" || new.len() >= NAME_LEN || old.is_empty() {
            return Err(FsError::Inval);
        }
        let old_slot = self.find_slot(old).ok_or(FsError::NoEnt)?;
        let old_is_dir = self.is_dir_slot(old_slot);
        self.parent_ok(new)?;
        let mut kids: Vec<(usize, String)> = Vec::new();
        if old_is_dir {
            let prefix = format!("{}/", old);
            if new.starts_with(&prefix) {
                return Err(FsError::Inval);
            }
            let count = self.num_files().min(MAX_FILES);
            for i in 0..count {
                if self.storage[TABLE_OFF + i * ENTRY_SIZE] == 0 {
                    continue;
                }
                let n = self.entry_name(i);
                if n.starts_with(&prefix) {
                    let renamed = format!("{}{}", new, &n[old.len()..]);
                    if renamed.len() >= NAME_LEN {
                        return Err(FsError::Inval);
                    }
                    kids.push((i, renamed));
                }
            }
        }
        if let Some(dest) = self.find_slot(new) {
            let dest_dir = self.is_dir_slot(dest);
            if dest_dir && !old_is_dir {
                return Err(FsError::IsDir);
            }
            if !dest_dir && old_is_dir {
                return Err(FsError::NotDir);
            }
            if dest_dir && !self.list_dir(new).is_empty() {
                return Err(FsError::NotEmpty);
            }
            self.clear_slot(dest);
        }
        for (i, renamed) in kids {
            self.set_name(i, &renamed);
        }
        self.set_name(old_slot, new);
        Ok(())
    }

    /// Достроить каталоги-родители для записей, уже лежащих в образе.
    fn materialize_parents(&mut self) {
        let count = self.num_files().min(MAX_FILES);
        let mut names: Vec<String> = Vec::new();
        for i in 0..count {
            if self.storage[TABLE_OFF + i * ENTRY_SIZE] == 0 {
                continue;
            }
            names.push(String::from(self.entry_name(i)));
        }
        for name in names {
            let mut missing: Vec<String> = Vec::new();
            let mut cur = String::from(parent(&name));
            while cur != "/" && !self.is_dir(&cur) {
                if self.find_slot(&cur).is_some() {
                    break;
                }
                let next = String::from(parent(&cur));
                missing.push(cur);
                cur = next;
            }
            for dir in missing.iter().rev() {
                let _ = self.mkdir(dir);
            }
        }
    }

    /// Имя i-го живого файла (для ls). Возвращает длину имени или -1.
    pub fn list(&self, index: usize, buf: &mut [u8]) -> isize {
        let count = self.num_files().min(MAX_FILES);
        let mut live = 0;
        for i in 0..count {
            let base = TABLE_OFF + i * ENTRY_SIZE;
            if self.storage[base] == 0 {
                continue;
            }
            if live == index {
                let name = self.entry_name(i);
                let n = name.len().min(buf.len());
                buf[..n].copy_from_slice(&name.as_bytes()[..n]);
                return n as isize;
            }
            live += 1;
        }
        -1
    }

    /// Размер файла (для ls -l).
    pub fn size_of(&self, name: &str) -> isize {
        match self.find_slot(name) {
            Some(slot) if !self.is_dir_slot(slot) => self.entry(slot).1 as isize,
            _ => -1,
        }
    }

    pub fn exists(&self, name: &str) -> bool {
        self.find_slot(name).is_some()
    }

    /// Каталог ли путь. Корень есть всегда. Префикс чужого имени — не каталог.
    pub fn is_dir(&self, name: &str) -> bool {
        if name == "/" {
            return true;
        }
        self.find_slot(name)
            .map(|s| self.is_dir_slot(s))
            .unwrap_or(false)
    }

    fn node_kind(&self, name: &str) -> Result<NodeKind, FsError> {
        if name == "/" {
            return Ok(NodeKind::Dir);
        }
        let Some(slot) = self.find_slot(name) else {
            return Ok(NodeKind::Missing);
        };
        if self.is_dir_slot(slot) {
            return Ok(NodeKind::Dir);
        }
        if self.modes[slot] & 0xF000 == 0xA000 {
            let size = self.entry(slot).1 as usize;
            if size > 4096 {
                return Err(FsError::Io);
            }
            let mut buf = vec![0u8; size];
            if size > 0 {
                let n = self.read_at(name, 0, &mut buf);
                if n != size as isize {
                    return Err(FsError::Io);
                }
            }
            return Ok(NodeKind::Symlink(buf));
        }
        Ok(NodeKind::Other)
    }

    /// Прямые дети каталога: только реальные записи, ровно на один компонент глубже.
    pub fn list_dir(&self, name: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if name != "/" && !self.is_dir(name) {
            return out;
        }
        let count = self.num_files().min(MAX_FILES);
        for i in 0..count {
            let base = TABLE_OFF + i * ENTRY_SIZE;
            if self.storage[base] == 0 {
                continue;
            }
            let full = self.entry_name(i);
            if parent(full) != name {
                continue;
            }
            let child = match full.rfind('/') {
                Some(pos) => &full[pos + 1..],
                None => full,
            };
            if !child.is_empty() && !out.iter().any(|c| c == child) {
                out.push(String::from(child));
            }
        }
        out
    }
}

/// Привести путь к каноническому виду "/a/b" (убирает ".", "..", "//").
/// Возвращает None, если результат не влезает в NAME_LEN.
fn canon(path: &str, buf: &mut [u8; PATH_MAX]) -> Option<usize> {
    let p = path.trim_end_matches('\0').trim_matches(' ');
    let mut comps: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                comps.pop();
            }
            other => comps.push(other),
        }
    }
    let full: String = if comps.is_empty() {
        String::from("/")
    } else {
        let mut s = String::new();
        for c in comps {
            s.push('/');
            s.push_str(c);
        }
        s
    };
    if full.len() >= PATH_MAX {
        return None;
    }
    buf[..full.len()].copy_from_slice(full.as_bytes());
    Some(full.len())
}

fn ext2_on() -> bool {
    crate::ext2::mounted()
}

/// Синтетические `/proc` и `/sys`. На диск не пишутся: ни на ext2, ни на ramdisk.
fn synth_children(name: &str) -> Option<Vec<String>> {
    let fixed: Option<&[&str]> = match name {
        "/proc" => Some(&["cpuinfo", "meminfo", "stat", "uptime", "self"]),
        "/proc/self" => Some(&["status", "cmdline"]),
        "/sys" => Some(&["devices", "kernel"]),
        "/sys/devices" => Some(&["system"]),
        "/sys/devices/system" => Some(&["cpu"]),
        "/sys/devices/system/cpu" => Some(&["online"]),
        "/sys/kernel" => Some(&["hostname"]),
        _ => None,
    };
    if let Some(kids) = fixed {
        let mut names: Vec<String> = kids.iter().copied().map(String::from).collect();
        if name == "/proc" {
            for tid in crate::task::proc_tids() {
                names.push(tid_name(tid));
            }
        }
        return Some(names);
    }
    if let Some(tid) = proc_dir_tid(name) {
        if crate::task::proc_alive(tid) {
            return Some(vec![String::from("status"), String::from("cmdline")]);
        }
    }
    None
}

/// `/proc/<цифры>` — каталог задачи. `self` и файлы вроде `uptime` сюда не входят.
fn proc_dir_tid(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("/proc/")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    parse_u64(rest)
}

fn parse_u64(text: &str) -> Option<u64> {
    let mut n: u64 = 0;
    if text.is_empty() {
        return None;
    }
    for b in text.bytes() {
        let d = b.checked_sub(b'0')?;
        if d > 9 {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(d as u64)?;
    }
    Some(n)
}

fn tid_name(tid: u64) -> String {
    let mut buf = [0u8; 20];
    let mut n = tid;
    let mut i = buf.len();
    if n == 0 {
        return String::from("0");
    }
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    String::from(core::str::from_utf8(&buf[i..]).unwrap_or("0"))
}

fn synth_body(name: &str) -> Option<String> {
    match name {
        "/proc/uptime" => {
            let ns = crate::time::monotonic_ns();
            let sec = ns / 1_000_000_000;
            let cent = (ns / 10_000_000) % 100;
            let hz = crate::apic::timer_hz().max(1);
            let cpus = crate::smp::cpu_count().max(1).min(crate::cpu::MAX_CPUS as u32) as usize;
            let idle_ticks: u64 = crate::interrupts::IDLE_TICKS[..cpus]
                .iter()
                .map(|t| t.load(core::sync::atomic::Ordering::Relaxed))
                .sum();
            let idle_cs = idle_ticks.saturating_mul(100) / hz;
            Some(format!(
                "{}.{:02} {}.{:02}\n",
                sec,
                cent,
                idle_cs / 100,
                idle_cs % 100
            ))
        }
        "/proc/cpuinfo" => Some(format!(
            "processor\t: 0\nsiblings\t: {}\n",
            crate::smp::cpu_count()
        )),
        "/proc/meminfo" => {
            let (total, free) = crate::memory::mem_bytes();
            let kb = free / 1024;
            // Свопа нет. MemAvailable — свободные кадры: отдавать больше нечем.
            Some(format!(
                "MemTotal: {} kB\nMemFree: {} kB\nMemAvailable: {} kB\n",
                total / 1024,
                kb,
                kb
            ))
        }
        "/proc/stat" => {
            let (created, running) = crate::task::proc_counts();
            let cpus = crate::smp::cpu_count().max(1).min(crate::cpu::MAX_CPUS as u32);
            let load = |c: usize| {
                (
                    crate::interrupts::USER_TICKS[c].load(core::sync::atomic::Ordering::Relaxed),
                    crate::interrupts::SYS_TICKS[c].load(core::sync::atomic::Ordering::Relaxed),
                    crate::interrupts::IDLE_TICKS[c].load(core::sync::atomic::Ordering::Relaxed),
                )
            };
            let mut user = 0u64;
            let mut sys = 0u64;
            let mut idle = 0u64;
            let mut out = String::new();
            for c in 0..cpus {
                let (u, s, i) = load(c as usize);
                user += u;
                sys += s;
                idle += i;
            }
            out.push_str(&alloc::format!(
                "cpu  {} 0 {} {} 0 0 0 0 0 0\n",
                user, sys, idle
            ));
            for c in 0..cpus {
                let (u, s, i) = load(c as usize);
                out.push_str(&alloc::format!(
                    "cpu{} {} 0 {} {} 0 0 0 0 0 0\n",
                    c, u, s, i
                ));
            }
            out.push_str(&alloc::format!("processes {}\nprocs_running {}\n", created, running));
            Some(out)
        }
        "/proc/self/status" => Some(crate::task::proc_self_status()),
        "/proc/self/cmdline" => Some(crate::task::proc_self_cmdline()),
        "/sys/devices/system/cpu/online" => {
            let cpus = crate::smp::cpu_count().max(1);
            if cpus == 1 {
                Some("0\n".into())
            } else {
                Some(format!("0-{}\n", cpus - 1))
            }
        }
        "/sys/kernel/hostname" => Some("rudra\n".into()),
        _ => proc_pid_file(name),
    }
}

fn proc_pid_file(name: &str) -> Option<String> {
    let rest = name.strip_prefix("/proc/")?;
    let (tid_text, leaf) = rest.split_once('/')?;
    let tid = parse_u64(tid_text)?;
    match leaf {
        "status" => crate::task::proc_status(tid),
        "cmdline" => crate::task::proc_cmdline(tid),
        _ => None,
    }
}

fn synth_mut(name: &str) -> bool {
    name == "/proc"
        || name.starts_with("/proc/")
        || name == "/sys"
        || name.starts_with("/sys/")
}

pub fn is_dir(name: &str) -> bool {
    if synth_children(name).is_some() {
        return true;
    }
    if synth_body(name).is_some() {
        return false;
    }
    if ext2_on() {
        crate::ext2::is_dir(name)
    } else {
        fs().is_dir(name)
    }
}

pub fn exists(name: &str) -> bool {
    if synth_children(name).is_some() || synth_body(name).is_some() {
        return true;
    }
    if ext2_on() {
        crate::ext2::exists(name)
    } else {
        fs().exists(name)
    }
}

pub fn size_of(name: &str) -> isize {
    if let Some(text) = synth_body(name) {
        return text.len() as isize;
    }
    if synth_children(name).is_some() {
        return 0;
    }
    if ext2_on() {
        crate::ext2::size_of(name)
    } else {
        fs().size_of(name)
    }
}

pub fn nlink_of(name: &str) -> u64 {
    if synth_children(name).is_some() {
        return 2;
    }
    if synth_body(name).is_some() {
        return 1;
    }
    if ext2_on() {
        crate::ext2::nlink_of(name)
    } else if fs().is_dir(name) {
        2
    } else {
        1
    }
}

/// Кэш страниц файлов: 16 слотов по 4 КиБ, ключ (имя, номер страницы).
/// Попадание читает из памяти, не идя на диск; промах по ровно 4 КиБ,
/// прочитанным с устройства целиком, заполняет слот. Частичные головной
/// и хвостовой куски читаются с устройства без кэширования. Запись файла
/// (write_canon), truncate, unlink и rename выкидывают слоты этого имени и,
/// на ext2, всех остальных имён того же inode: жёсткая ссылка делит данные.
/// Проверка записи ext2 идёт в блочный слой и этот кэш не видит.
const PAGE_SLOTS: usize = 16;
const PAGE_SZ: usize = 4096;

struct PageSlot {
    name: String,
    page: u32,
    data: Box<[u8; PAGE_SZ]>,
}

struct PageCache {
    /// Каждая мутация увеличивает счётчик. Заполнение, начатое раньше, не записывается.
    gen: u64,
    next: usize,
    slots: [Option<PageSlot>; PAGE_SLOTS],
}

static PAGE: Mutex<PageCache> = Mutex::new(PageCache {
    gen: 0,
    next: 0,
    slots: [
        None, None, None, None, None, None, None, None,
        None, None, None, None, None, None, None, None,
    ],
});

fn with_page<R>(f: impl FnOnce(&mut PageCache) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut PAGE.lock()))
}

fn page_lookup(name: &str, page: u32) -> Option<Box<[u8; PAGE_SZ]>> {
    with_page(|c| {
        for slot in c.slots.iter().flatten() {
            if slot.name == name && slot.page == page {
                return Some(slot.data.clone());
            }
        }
        None
    })
}

fn page_gen() -> u64 {
    with_page(|c| c.gen)
}

fn page_store(name: &str, page: u32, data: &[u8; PAGE_SZ], gen: u64) {
    with_page(|c| {
        if c.gen != gen {
            return;
        }
        for slot in c.slots.iter_mut().flatten() {
            if slot.name == name && slot.page == page {
                slot.data.copy_from_slice(data);
                return;
            }
        }
        let i = c.next % PAGE_SLOTS;
        c.next = c.next.wrapping_add(1);
        c.slots[i] = Some(PageSlot {
            name: String::from(name),
            page,
            data: Box::new(*data),
        });
    });
}

fn page_inval(name: &str) {
    // Сначала inode, потом слоты: лок страниц не держим поверх ext2.
    let ino = if ext2_on() {
        crate::ext2::ino_of(name)
    } else {
        None
    };
    let cached: Vec<String> = with_page(|c| c.slots.iter().flatten().map(|s| s.name.clone()).collect());
    let mut also = Vec::new();
    if let Some(ino) = ino {
        for n in &cached {
            if n != name && crate::ext2::ino_of(n) == Some(ino) {
                also.push(n.clone());
            }
        }
    }
    with_page(|c| {
        c.gen = c.gen.wrapping_add(1);
        for slot in c.slots.iter_mut() {
            let drop_it = match slot {
                Some(s) if s.name == name => true,
                Some(s) => also.iter().any(|n| n == &s.name),
                None => false,
            };
            if drop_it {
                *slot = None;
            }
        }
    });
}

#[cfg(test)]
pub(crate) fn test_ram_used() -> usize {
    fs().data_used()
}

#[cfg(test)]
pub(crate) fn test_ram_leave(room: usize) -> usize {
    let mut g = fs();
    let old = g.data_used();
    let room = room.min(DISK_SIZE - DATA_OFF);
    g.set_data_used(DISK_SIZE - DATA_OFF - room);
    old
}

#[cfg(test)]
pub(crate) fn test_ram_data_used(n: usize) {
    fs().set_data_used(n);
}

#[cfg(test)]
pub(crate) fn page_cache_poke(name: &str, data: &[u8]) -> bool {
    // Тестовый upsert страницы 0: правит существующий слот или занимает
    // свободный (круговой вытеснитель последнего).
    with_page(|c| {
        let mut page = Box::new([0u8; PAGE_SZ]);
        let n = data.len().min(PAGE_SZ);
        page[..n].copy_from_slice(&data[..n]);
        for slot in c.slots.iter_mut().flatten() {
            if slot.name == name && slot.page == 0 {
                slot.data = page;
                return true;
            }
        }
        if let Some(i) = c.slots.iter().position(|s| s.is_none()) {
            c.slots[i] = Some(PageSlot { name: String::from(name), page: 0, data: page });
            return true;
        }
        let i = c.next % PAGE_SLOTS;
        c.next = c.next.wrapping_add(1);
        c.slots[i] = Some(PageSlot { name: String::from(name), page: 0, data: page });
        true
    })
}

fn device_read_at(name: &str, offset: u64, buf: &mut [u8]) -> isize {
    if ext2_on() {
        crate::ext2::read_at(name, offset, buf)
    } else {
        fs().read_at(name, offset, buf)
    }
}

pub fn read_at(name: &str, offset: u64, buf: &mut [u8]) -> isize {
    if let Some(text) = synth_body(name) {
        let bytes = text.as_bytes();
        let start = offset as usize;
        if start >= bytes.len() {
            return 0;
        }
        let n = (bytes.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&bytes[start..start + n]);
        return n as isize;
    }
    if buf.is_empty() {
        return 0;
    }
    let start = offset as usize;
    let mut done = 0usize;
    // Головной кусок до границы страницы — с устройства, не кэшируем.
    if start % PAGE_SZ != 0 {
        let aligned_end = ((start / PAGE_SZ) + 1) * PAGE_SZ;
        let want = aligned_end.min(start + buf.len()) - start;
        let n = device_read_at(name, offset, &mut buf[..want]);
        if n <= 0 {
            return n;
        }
        done = n as usize;
        if done < want {
            return done as isize; // короткое чтение — EOF
        }
    }
    // Страничные куски: попадание — из кэша, промах на целых 4 КиБ — в кэш.
    while done < buf.len() {
        let pos = start + done;
        let chunk = PAGE_SZ.min(buf.len() - done);
        if chunk == PAGE_SZ {
            let pg = (pos / PAGE_SZ) as u32;
            if let Some(data) = page_lookup(name, pg) {
                buf[done..done + PAGE_SZ].copy_from_slice(&data[..]);
                done += PAGE_SZ;
                continue;
            }
            let gen = page_gen();
            let n = device_read_at(name, pos as u64, &mut buf[done..done + PAGE_SZ]);
            if n <= 0 {
                if done == 0 {
                    return n; // ошибка целиком (нет файла) — проброс
                }
                break;
            }
            if n as usize == PAGE_SZ {
                let mut data = Box::new([0u8; PAGE_SZ]);
                data.copy_from_slice(&buf[done..done + PAGE_SZ]);
                page_store(name, pg, &data, gen);
            }
            done += n as usize;
            if (n as usize) < PAGE_SZ {
                break; // EOF посередине файла
            }
        } else {
            // Хвост меньше страницы — с устройства.
            let n = device_read_at(name, pos as u64, &mut buf[done..]);
            if n <= 0 {
                if done == 0 {
                    return n; // ошибка целиком (нет файла) — проброс
                }
                break;
            }
            done += n as usize;
            break;
        }
    }
    done as isize
}

pub fn list_dir(name: &str) -> Vec<String> {
    if let Some(kids) = synth_children(name) {
        return kids;
    }
    let mut names = if ext2_on() {
        crate::ext2::list_dir(name)
    } else {
        fs().list_dir(name)
    };
    if name == "/" {
        if !names.iter().any(|n| n == "proc") {
            names.push("proc".into());
        }
        if !names.iter().any(|n| n == "sys") {
            names.push("sys".into());
        }
    }
    names
}

pub fn parent_ok(name: &str) -> Result<(), FsError> {
    if ext2_on() {
        crate::ext2::parent_ok(name)
    } else {
        fs().parent_ok(name)
    }
}

pub fn mkdir(name: &str) -> Result<(), FsError> {
    mkdir_mode(name, 0o755)
}

/// `perm` — уже после umask, только биты 0777. Тип каталога ставит слой.
pub fn mkdir_mode(name: &str, perm: u16) -> Result<(), FsError> {
    if synth_mut(name) {
        return Err(if synth_children(name).is_some() {
            FsError::Exist
        } else {
            FsError::Perm
        });
    }
    if ext2_on() {
        crate::ext2::mkdir_mode(name, perm)
    } else {
        fs().mkdir_perm(name, perm)
    }
}

/// Владелец (uid, gid) файла. ext2 читает inode; синтетика и RFS2 — root (0, 0):
/// у них хранить владельца некуда.
pub fn owner_of(name: &str) -> Option<(u32, u32)> {
    if synth_children(name).is_some() || synth_body(name).is_some() {
        return Some((0, 0));
    }
    if ext2_on() {
        crate::ext2::owner_of(name)
    } else if fs().exists(name) || fs().is_dir(name) {
        Some((0, 0))
    } else {
        None
    }
}

/// Полный режим с типом. Синтетика: каталог 0755, файл 0644.
pub fn mode_of(name: &str) -> Option<u32> {
    if synth_children(name).is_some() {
        return Some(0o040755);
    }
    if synth_body(name).is_some() {
        return Some(0o100644);
    }
    if ext2_on() {
        crate::ext2::mode_of(name)
    } else {
        fs().stored_mode(name)
    }
}

/// Пишет биты 07777, тип не трогает. Проверки владельца нет.
/// Последняя ссылка разворачивается: права получает цель.
pub fn chmod(path: &str, perm: u16) -> Result<(), FsError> {
    let owned = walk(path, true)?;
    let name = owned.as_str();
    if synth_children(name).is_some() || synth_body(name).is_some() || synth_mut(name) {
        return Err(FsError::Perm);
    }
    if ext2_on() {
        crate::ext2::chmod(name, perm)
    } else {
        fs().set_perm(name, perm)
    }
}

/// Создать пустой обычный файл. Если путь уже есть — `Exist` или `IsDir`.
pub fn create_file(name: &str, perm: u16) -> Result<(), FsError> {
    if synth_mut(name) {
        return Err(FsError::Perm);
    }
    if ext2_on() {
        crate::ext2::create_file(name, perm)
    } else {
        fs().make_file(name, perm)
    }
}

pub fn rmdir(name: &str) -> Result<(), FsError> {
    if synth_children(name).is_some() {
        return Err(FsError::NotEmpty);
    }
    if synth_mut(name) {
        return Err(FsError::NotDir);
    }
    if ext2_on() {
        crate::ext2::rmdir(name)
    } else {
        fs().rmdir(name)
    }
}

/// Жёсткая ссылка. На ext2 — второе имя того же inode. Каталог — `Perm`,
/// потолок счётчика — `Mlink`, ext4 — `RoFs`. Ramdisk inode не хранит:
/// существующий файл даёт `NotSup`, а не копию байтов.
pub fn link(old: &str, new: &str) -> Result<(), FsError> {
    if synth_children(new).is_some() || synth_body(new).is_some() {
        return Err(FsError::Exist);
    }
    if synth_mut(old)
        || synth_mut(new)
        || synth_children(old).is_some()
        || synth_body(old).is_some()
    {
        return Err(FsError::Perm);
    }
    if ext2_on() {
        return crate::ext2::link(old, new);
    }
    if !fs().exists(old) {
        return Err(FsError::NoEnt);
    }
    if fs().is_dir(old) {
        return Err(FsError::Perm);
    }
    Err(FsError::NotSup)
}

/// Символьная ссылка. Короткий путь на ext2 лежит в `i_block`, длинный —
/// в блоках, режим остаётся `0120777`. Ramdisk хранит цель байтами файла
/// и тем же режимом. Существующее имя — `Exist`. ext4 — `RoFs` до поиска.
/// Пустой путь, `.` и `..` — `Inval`. Пустая цель допустима.
pub fn symlink(target: &[u8], path: &str) -> Result<(), FsError> {
    if target.len() > 1024 {
        return Err(FsError::Inval);
    }
    if synth_children(path).is_some() || synth_body(path).is_some() {
        return Err(FsError::Exist);
    }
    if synth_mut(path) {
        return Err(FsError::Perm);
    }
    if ext2_on() {
        crate::ext2::symlink(target, path)
    } else {
        fs().make_symlink(path, target)
    }
}

/// Цель ссылки. Не ссылка — `Inval`, нет имени — `NoEnt`. По ссылке не идёт.
pub fn readlink(path: &str) -> Result<Vec<u8>, FsError> {
    match classify(path)? {
        NodeKind::Symlink(target) => Ok(target),
        NodeKind::Missing => Err(FsError::NoEnt),
        _ => Err(FsError::Inval),
    }
}

pub fn is_symlink(path: &str) -> bool {
    matches!(classify(path), Ok(NodeKind::Symlink(_)))
}

/// Поставить размер файла. Каталог — `IsDir`, нет пути — `NoEnt`.
/// ext4 — `RoFs` до поиска. Длиннее `TRUNC_CAP` или адресации ext2 — `FBig`.
/// Рост ext2 — дыра (размер растёт, блоки не выделяются). Рост ramdisk
/// дописывает нули или `NoSpc`. Усечение не воскрешает хвост.
pub fn truncate(path: &str, len: u64) -> Result<(), FsError> {
    let owned = walk(path, true)?;
    let name = owned.as_str();
    if synth_children(name).is_some() {
        return Err(FsError::IsDir);
    }
    if synth_body(name).is_some() || synth_mut(name) {
        return Err(FsError::Inval);
    }
    page_inval(name);
    let r = if ext2_on() {
        crate::ext2::truncate(name, len)
    } else if !fs().exists(name) {
        Err(FsError::NoEnt)
    } else if fs().is_dir(name) {
        Err(FsError::IsDir)
    } else if len > TRUNC_CAP {
        Err(FsError::FBig)
    } else {
        fs().truncate_file(name, len as usize)
    };
    page_inval(name);
    r
}

fn falloc_prep(path: &str) -> Result<String, FsError> {
    let owned = walk(path, true)?;
    let name = owned.as_str();
    if synth_children(name).is_some() {
        return Err(FsError::IsDir);
    }
    if synth_body(name).is_some() || synth_mut(name) {
        return Err(FsError::Inval);
    }
    Ok(owned)
}

/// Занять диапазон и поставить размер `end`, если он больше текущего.
/// Рост ext2 пишет нули только в новые блоки диапазона: дыра перед `start`
/// остаётся дырой. Рост ramdisk дописывает нули до `end`. ext4 — `RoFs`.
pub fn fallocate_grow(path: &str, start: u64, end: u64) -> Result<(), FsError> {
    let owned = falloc_prep(path)?;
    let name = owned.as_str();
    page_inval(name);
    let r = if ext2_on() {
        crate::ext2::allocate_span(name, start, end, Some(end))
    } else if end > TRUNC_CAP {
        Err(FsError::FBig)
    } else {
        fs().fallocate_grow(name, end as usize)
    };
    page_inval(name);
    r
}

/// Занять дыры внутри уже существующего размера. Размер не меняется.
/// Диапазон за `i_size` ext2 не резервирует: вызывающий получит отказ раньше.
pub fn fallocate_keep(path: &str, start: u64, end: u64) -> Result<(), FsError> {
    let owned = falloc_prep(path)?;
    let name = owned.as_str();
    page_inval(name);
    let r = if ext2_on() {
        crate::ext2::allocate_span(name, start, end, None)
    } else if !fs().exists(name) {
        Err(FsError::NoEnt)
    } else if fs().is_dir(name) {
        Err(FsError::IsDir)
    } else {
        Ok(())
    };
    page_inval(name);
    r
}

/// Занулить пересечение диапазона с файлом. Размер не меняется.
pub fn fallocate_punch(path: &str, start: u64, end: u64) -> Result<(), FsError> {
    let owned = falloc_prep(path)?;
    let name = owned.as_str();
    page_inval(name);
    let r = if ext2_on() {
        crate::ext2::punch_span(name, start, end)
    } else {
        fs().punch_file(name, start, end)
    };
    page_inval(name);
    r
}

pub fn unlink(name: &str) -> Result<(), FsError> {
    if synth_mut(name) {
        return Err(FsError::Perm);
    }
    page_inval(name);
    let r = if ext2_on() {
        crate::ext2::unlink(name)
    } else {
        fs().unlink(name)
    };
    page_inval(name);
    r
}

pub fn rename(old: &str, new: &str) -> Result<(), FsError> {
    if synth_mut(old) || synth_mut(new) {
        return Err(FsError::Perm);
    }
    page_inval(old);
    page_inval(new);
    let r = if ext2_on() {
        crate::ext2::rename(old, new)
    } else {
        fs().rename(old, new)
    };
    page_inval(old);
    page_inval(new);
    r
}

/// Разрешить путь относительно cwd в каноническое имя FS.
pub fn resolve(cwd: &str, path: &str) -> Option<String> {
    let joined = if path.starts_with('/') {
        String::from(path)
    } else if cwd == "/" {
        let mut s = String::from("/");
        s.push_str(path);
        s
    } else {
        let mut s = String::from(cwd);
        s.push('/');
        s.push_str(path);
        s
    };
    let mut buf = [0u8; PATH_MAX];
    match canon(&joined, &mut buf) {
        Some(len) => Some(String::from(
            core::str::from_utf8(&buf[..len]).unwrap_or("/"),
        )),
        None => None,
    }
}

const MAX_SYMLINKS: usize = 40;

fn join_path(parts: &[String]) -> Result<String, FsError> {
    if parts.is_empty() {
        return Ok(String::from("/"));
    }
    let mut s = String::new();
    for p in parts {
        s.push('/');
        s.push_str(p);
        if s.len() >= PATH_MAX {
            return Err(FsError::NameTooLong);
        }
    }
    Ok(s)
}

fn classify(path: &str) -> Result<NodeKind, FsError> {
    if path.is_empty() {
        return Err(FsError::NoEnt);
    }
    if path == "/" || synth_children(path).is_some() {
        return Ok(NodeKind::Dir);
    }
    if synth_body(path).is_some() {
        return Ok(NodeKind::Other);
    }
    if ext2_on() {
        crate::ext2::node_kind(path)
    } else {
        fs().node_kind(path)
    }
}

/// Разобрать путь по компонентам. `follow_last` — идти по последней ссылке
/// (`stat`, `open`, `chmod`, `truncate`, `chdir`, `execve`). Промежуточные
/// ссылки разворачиваются всегда. `..` внутри цели снимает уже пройденный
/// компонент. Больше 40 переходов — `Loop`. Пустая цель — `NoEnt`.
/// Висячая последняя компонента остаётся в пути: создание идёт в цель,
/// а не поверх имени ссылки.
pub fn walk(path: &str, follow_last: bool) -> Result<String, FsError> {
    if path.is_empty() {
        return Err(FsError::NoEnt);
    }
    let mut comps: Vec<String> = path
        .split('/')
        .filter(|c| !c.is_empty())
        .map(String::from)
        .collect();
    let mut stack: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut hops = 0usize;
    while i < comps.len() {
        let c = comps[i].clone();
        i += 1;
        if c.is_empty() || c == "." {
            continue;
        }
        if c == ".." {
            stack.pop();
            continue;
        }
        stack.push(c);
        let is_last = i == comps.len();
        if is_last && !follow_last {
            break;
        }
        let cur = join_path(&stack)?;
        match classify(&cur)? {
            NodeKind::Missing => {
                if is_last {
                    return Ok(cur);
                }
                return Err(FsError::NoEnt);
            }
            NodeKind::Symlink(target) => {
                hops += 1;
                if hops > MAX_SYMLINKS {
                    return Err(FsError::Loop);
                }
                stack.pop();
                if target.is_empty() {
                    return Err(FsError::NoEnt);
                }
                let text = core::str::from_utf8(&target).map_err(|_| FsError::Inval)?;
                if text.starts_with('/') {
                    stack.clear();
                }
                let parts: Vec<String> = text
                    .split('/')
                    .filter(|p| !p.is_empty())
                    .map(String::from)
                    .collect();
                let mut rest = parts;
                if i < comps.len() {
                    rest.extend(comps[i..].iter().cloned());
                }
                comps.truncate(i);
                comps.extend(rest);
            }
            NodeKind::Dir => {}
            NodeKind::Other => {
                if !is_last {
                    return Err(FsError::NotDir);
                }
            }
        }
    }
    join_path(&stack)
}

fn with_name<R>(path: &[u8], f: impl FnOnce(&str) -> R, default: R) -> R {
    let s = match core::str::from_utf8(path) {
        Ok(s) => s,
        Err(_) => return default,
    };
    let mut buf = [0u8; PATH_MAX];
    match canon(s, &mut buf) {
        Some(len) => f(core::str::from_utf8(&buf[..len]).unwrap_or("")),
        None => default,
    }
}

/// Прочитать файл (путь из user/kernel памяти, игнорирует cwd).
pub fn read_path(path: &[u8], buf: &mut [u8]) -> isize {
    with_name(path, |n| read_at(n, 0, buf), -1)
}

pub fn write_path(path: &[u8], data: &[u8]) -> isize {
    with_name(
        path,
        |n| match write_canon(n, data) {
            Ok(n) => n as isize,
            Err(_) => -1,
        },
        -1,
    )
}

pub fn delete_path(path: &[u8]) -> bool {
    with_name(path, |n| unlink(n).is_ok(), false)
}

pub fn list_index(index: usize, buf: &mut [u8]) -> isize {
    fs().list(index, buf)
}

/// Размер файла по пути (для execve/spawn).
pub fn size_path(path: &[u8]) -> isize {
    with_name(path, |n| size_of(n), -1)
}

pub fn read_file_to_vec(path: &[u8]) -> Option<Vec<u8>> {
    let size = size_path(path);
    if size <= 0 {
        return None;
    }
    let mut v = vec![0u8; size as usize];
    match read_path(path, &mut v) {
        n if n == size => Some(v),
        _ => None,
    }
}

/// Прочитать файл по каноническому имени в Vec (для execve). Идёт через
/// постраничный кэш: повторные execve бинарников не трогают диск.
/// Последняя ссылка разворачивается: в образ попадает цель, не её текст.
pub fn read_canon(path: &str) -> Option<Vec<u8>> {
    let owned = walk(path, true).ok()?;
    let name = owned.as_str();
    if let Some(text) = synth_body(name) {
        return Some(text.into_bytes());
    }
    let size = size_of(name);
    if size <= 0 {
        return None;
    }
    let mut v = vec![0u8; size as usize];
    let n = read_at(name, 0, &mut v);
    if n == size {
        Some(v)
    } else {
        None
    }
}

/// Удалить файл по каноническому имени.
pub fn delete_canon(name: &str) -> bool {
    unlink(name).is_ok()
}

/// Создать/перезаписать файл по каноническому имени.
/// Последняя ссылка разворачивается, поэтому запись не затирает inode ссылки.
pub fn write_canon(path: &str, data: &[u8]) -> Result<usize, FsError> {
    let owned = walk(path, true)?;
    let name = owned.as_str();
    if synth_mut(name) {
        return Err(FsError::Perm);
    }
    page_inval(name);
    if ext2_on() {
        crate::ext2::write_file(name, data)?;
    } else if fs().write(name, data) < 0 {
        return Err(FsError::Io);
    }
    page_inval(name);
    Ok(data.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{serial_print, serial_println};

    #[test_case]
    fn ramfs_roundtrip() {
        serial_print!("test ramfs_roundtrip... ");
        assert!(write_path(b"/test.txt", b"hello fs") > 0);
        let mut buf = [0u8; 32];
        let n = read_path(b"/test.txt", &mut buf) as usize;
        assert_eq!(&buf[..n], b"hello fs");
        // read_at с позиции
        assert_eq!(fs().read_at("/test.txt", 6, &mut buf), 2);
        assert_eq!(&buf[..2], b"fs");
        assert!(delete_path(b"/test.txt"));
        assert_eq!(read_path(b"/test.txt", &mut buf), -1);
        serial_println!("[ok]");
    }

    #[test_case]
    fn page_cache_serves_reads_until_write() {
        serial_print!("test page_cache_serves_reads_until_write... ");
        assert!(write_path(b"/pcache.txt", b"one") > 0);
        // Прямое чтение 3 байт с offset 0 — страничный путь: головой нет,
        // кусок 3 байта < 4096 — хвостовой, с устройства, не кэшируется.
        let mut buf = [0u8; 4096];
        let n = read_path(b"/pcache.txt", &mut buf) as usize;
        assert_eq!(&buf[..n], b"one");
        // Отравляем страницу 0 в кэше: следующее чтение ровно 4 КиБ
        // обслуживается из кэша целиком, префикс — отравленный.
        let mut poison = [0u8; PAGE_SZ];
        poison[..3].copy_from_slice(b"ZZZ");
        assert!(page_cache_poke("/pcache.txt", &poison));
        let n = read_at("/pcache.txt", 0, &mut buf) as usize;
        assert_eq!(n, PAGE_SZ);
        assert_eq!(&buf[..3], b"ZZZ");
        // Запись выкидывает слот: снова читаем с устройства.
        assert!(write_path(b"/pcache.txt", b"two") > 0);
        let n = read_path(b"/pcache.txt", &mut buf) as usize;
        assert_eq!(&buf[..n], b"two");
        assert!(delete_path(b"/pcache.txt"));
        let mut small = [0u8; 8];
        assert_eq!(read_path(b"/pcache.txt", &mut small), -1);
        serial_println!("[ok]");
    }

    #[test_case]
    fn ramfs_dirs() {
        serial_print!("test ramfs_dirs... ");
        assert!(fs().is_dir("/"));
        // Файл без родителей не создаёт каталоги и сам не появляется.
        assert!(write_path(b"/zd/orphan.txt", b"no") < 0);
        assert!(!fs().is_dir("/zd"));
        assert!(fs().mkdir("/zd").is_ok());
        assert!(fs().mkdir("/zd/sub").is_ok());
        assert_eq!(fs().mkdir("/zd/sub"), Err(FsError::Exist));
        assert!(write_path(b"/zd/sub/f.txt", b"x") > 0);
        assert!(fs().is_dir("/zd"));
        assert!(fs().is_dir("/zd/sub"));
        assert!(!fs().is_dir("/zd/sub/f.txt"));
        let kids = fs().list_dir("/zd");
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0], "sub");
        let kids = fs().list_dir("/zd/sub");
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0], "f.txt");
        // Непустой каталог не удаляется. Файл — не каталог.
        assert_eq!(fs().rmdir("/zd"), Err(FsError::NotEmpty));
        assert_eq!(fs().rmdir("/zd/sub/f.txt"), Err(FsError::NotDir));
        assert!(fs().rename("/zd/sub/f.txt", "/zd/g.txt").is_ok());
        assert!(fs().list_dir("/zd/sub").is_empty());
        assert_eq!(fs().list_dir("/zd").len(), 2);
        assert!(delete_path(b"/zd/g.txt"));
        assert!(fs().rmdir("/zd/sub").is_ok());
        assert!(fs().rmdir("/zd").is_ok());
        assert!(!fs().is_dir("/zd"));
        serial_println!("[ok]");
    }

    #[test_case]
    fn path_resolve() {
        serial_print!("test path_resolve... ");
        assert_eq!(resolve("/", "/bin//ls").unwrap(), "/bin/ls");
        assert_eq!(resolve("/bin", "ls").unwrap(), "/bin/ls");
        assert_eq!(resolve("/bin", "../etc/x").unwrap(), "/etc/x");
        assert_eq!(resolve("/bin", "..").unwrap(), "/");
        assert_eq!(resolve("/", ".").unwrap(), "/");
        assert_eq!(resolve("/a/b", "../../c").unwrap(), "/c");
        serial_println!("[ok]");
    }

    #[test_case]
    fn file_mode_survives_rewrite() {
        serial_print!("test file_mode_survives_rewrite... ");
        assert!(write_path(b"/mode-new.txt", b"ab") > 0);
        assert_eq!(mode_of("/mode-new.txt"), Some(0o100644));
        assert!(chmod("/mode-new.txt", 0o600).is_ok());
        assert_eq!(mode_of("/mode-new.txt"), Some(0o100600));
        assert!(write_path(b"/mode-new.txt", b"abcd") > 0);
        assert_eq!(mode_of("/mode-new.txt"), Some(0o100600));
        assert!(create_file("/mode-new.txt", 0o700).is_err());
        assert!(unlink("/mode-new.txt").is_ok());
        assert!(create_file("/mode-c.txt", 0o711).is_ok());
        assert_eq!(mode_of("/mode-c.txt"), Some(0o100711));
        assert!(write_path(b"/mode-c.txt", b"z") > 0);
        assert_eq!(mode_of("/mode-c.txt"), Some(0o100711));
        assert!(chmod("/mode-c.txt", 0o4755).is_ok());
        assert_eq!(mode_of("/mode-c.txt"), Some(0o104755));
        assert!(mkdir_mode("/mode-d", 0o700).is_ok());
        assert_eq!(mode_of("/mode-d"), Some(0o040700));
        assert!(chmod("/mode-d", 0o750).is_ok());
        assert_eq!(mode_of("/mode-d"), Some(0o040750));
        assert_eq!(chmod("/no-mode-file", 0o644), Err(FsError::NoEnt));
        assert!(chmod("/proc/uptime", 0o777).is_err());
        assert_eq!(mode_of("/proc/uptime"), Some(0o100644));
        assert_eq!(mode_of("/proc"), Some(0o040755));
        assert!(unlink("/mode-c.txt").is_ok());
        assert!(rmdir("/mode-d").is_ok());
        serial_println!("[ok]");
    }

    #[test_case]
    fn proc_uptime_is_readable() {
        serial_print!("test proc_uptime_is_readable... ");
        assert!(is_dir("/proc"));
        assert!(exists("/proc/uptime"));
        assert!(!is_dir("/proc/uptime"));
        let names = list_dir("/proc");
        assert!(names.iter().any(|n| n == "uptime"));
        assert!(names.iter().any(|n| n == "cpuinfo"));
        assert!(names.iter().any(|n| n == "meminfo"));
        assert!(names.iter().any(|n| n == "stat"));
        assert!(names.iter().any(|n| n == "self"));
        assert!(is_dir("/proc/self"));
        assert!(exists("/proc/self/status"));
        assert!(!is_dir("/proc/self/status"));
        let mut status = [0u8; 256];
        {
            let n = read_at("/proc/self/status", 0, &mut status);
            let text = core::str::from_utf8(&status[..n as usize]).unwrap();
            assert!(text.contains("Name:\tkernel\n"), "{}", text);
            assert!(text.contains("State:\tS\n"), "{}", text);
            assert!(text.contains("Seccomp:\t0\n"), "{}", text);
        }
        assert!(!exists("/proc/1"));
        assert!(!is_dir("/proc/1"));
        assert!(read_at("/proc/1/status", 0, &mut status) < 0);
        assert!(list_dir("/proc").iter().all(|n| !n.bytes().all(|b| b.is_ascii_digit())));
        let n = read_at("/proc/self/cmdline", 0, &mut status);
        assert!(n >= 6);
        assert_eq!(&status[..6], b"kernel");
        assert_eq!(unlink("/proc/self/status"), Err(FsError::Perm));
        assert!(list_dir("/").iter().any(|n| n == "proc"));
        let mut buf = [0u8; 64];
        let n = read_at("/proc/uptime", 0, &mut buf);
        assert!(n > 2, "n {}", n);
        assert!(buf[0].is_ascii_digit());
        assert!(buf[..n as usize].contains(&b' '));
        assert!(read_at("/proc/cpuinfo", 0, &mut buf) > 0);
        let mut wide = [0u8; 512];
        let n = read_at("/proc/meminfo", 0, &mut wide);
        assert!(n > 0);
        let text = core::str::from_utf8(&wide[..n as usize]).unwrap();
        let total = kb_field(text, "MemTotal:");
        let free = kb_field(text, "MemFree:");
        let avail = kb_field(text, "MemAvailable:");
        assert!(total > 0);
        assert!(free <= total);
        assert_eq!(avail, free);
        let n = read_at("/proc/stat", 0, &mut wide);
        let text = core::str::from_utf8(&wide[..n as usize]).unwrap();
        assert!(text.starts_with("cpu  "));
        assert!(text.contains("processes "));
        assert!(text.contains("procs_running "));
        assert_eq!(unlink("/proc/uptime"), Err(FsError::Perm));
        assert!(write_canon("/proc/uptime", b"x").is_err());
        serial_println!("[ok]");
    }

    #[test_case]
    fn sys_online_lists_cpus() {
        serial_print!("test sys_online_lists_cpus... ");
        assert!(is_dir("/sys"));
        assert!(is_dir("/sys/devices/system/cpu"));
        assert!(is_dir("/sys/kernel"));
        assert!(exists("/sys/devices/system/cpu/online"));
        assert!(exists("/sys/kernel/hostname"));
        assert!(!is_dir("/sys/devices/system/cpu/online"));
        assert!(list_dir("/").iter().any(|n| n == "sys"));
        assert!(list_dir("/sys").iter().any(|n| n == "devices"));
        let mut buf = [0u8; 16];
        let n = read_at("/sys/devices/system/cpu/online", 0, &mut buf);
        let cpus = crate::smp::cpu_count().max(1);
        let expect = if cpus == 1 {
            alloc::format!("0\n")
        } else {
            alloc::format!("0-{}\n", cpus - 1)
        };
        assert_eq!(&buf[..n as usize], expect.as_bytes());
        let n = read_at("/sys/kernel/hostname", 0, &mut buf);
        assert_eq!(&buf[..n as usize], b"rudra\n");
        assert_eq!(mkdir("/sys"), Err(FsError::Exist));
        assert_eq!(rmdir("/sys/kernel"), Err(FsError::NotEmpty));
        assert_eq!(unlink("/sys/kernel/hostname"), Err(FsError::Perm));
        assert!(write_canon("/sys/kernel/hostname", b"x").is_err());
        serial_println!("[ok]");
    }

    fn kb_field(text: &str, key: &str) -> u64 {
        let line = text.lines().find(|l| l.starts_with(key)).expect(key);
        let num = line.split_whitespace().nth(1).expect("kb");
        num.parse().expect("kb number")
    }
}
