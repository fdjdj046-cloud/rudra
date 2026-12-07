//! Слой совместимости с Linux ABI: запуск статических Linux-бинарников
//! (glibc/musl) без перекомпиляции.
//!
//! Реализовано подмножество syscall'ов x86_64: файловый ввод-вывод поверх
//! ext2 (если смонтирован) или RFS2 (open/openat/read/write/close/lseek/
//! dup2/fcntl), каталоги (getdents64/stat/newfstatat/statx/mkdir/rmdir/
//! unlink/rename/chdir/getcwd), память (brk/mmap, munmap отдаёт кадры, mprotect меняет PTE), процессы
//! (clone/fork/execve/wait4/exit) и pthreads (clone с CLONE_VM, futex,
//! arch_prctl, set_tid_address/robust_list), pipe/pipe2, poll, время,
//! uname, reboot, getrandom и мелочь.
//!
//! UDP/`AF_INET` и TCP есть (петля и провод). IPv6 — петля `::1` и
//! link-local `fe80::/10` с NDP (`AF_INET6`). Глобальный адрес —
//! `ENETUNREACH`. `AF_NETLINK` — только `NETLINK_ROUTE`: дамп интерфейсов
//! и адресов. Группы, уведомления и маршруты — `EOPNOTSUPP`.
//! Сигналы 1–31 доставляются на возврате из syscall и с тика в ring 3, если
//! задан `SA_RESTORER`. Смерть по сигналу — `WIFSIGNALED`. Блокирующий сон,
//! futex, pipe, poll, recvfrom, `flock`, `F_SETLKW` и `F_OFD_SETLKW`
//! возвращают `EINTR`.
//! Чтение консоли — нет.
//! Задача стартует как root (uid/gid 0). `setuid`/`setgid` меняют id.
//! `seccomp` strict режет всё, кроме read, write, rt_sigreturn и exit.
//! Номер 1024 — резолвер ленивого PLT: он идёт до фильтра и пишет только
//! уже посчитанный адрес в известный слот GOT.
//! epoll — level и edge по номеру fd. poll и select видят готовый epoll-fd.
//! `FD_CLOEXEC` хранится на номере: `O_CLOEXEC`, `SOCK_CLOEXEC`, `EPOLL_CLOEXEC`,
//! `pipe2` и `fcntl(F_SETFD)`. `execve` такие номера закрывает.
//! `accept` (43) отдаёт блокирующий сокет без этого бита. `accept4` (288)
//! принимает только `SOCK_NONBLOCK` и `SOCK_CLOEXEC`; другой бит — `EINVAL`
//! до поиска fd.
//! `dup3` (292) — это `dup2` плюс флаг: только `O_CLOEXEC`, иначе `EINVAL`
//! до поиска fd. `old == new` у `dup3` — `EINVAL`. Вытесненный номер
//! закрывается как `close`, включая сброс буфера файла.
//! Файловый mmap возвращает ENODEV. Анонимный пишет те же биты, что `mprotect`.
//! `munmap` отдаёт кадр после сброса TLB.
//! `mprotect` пишет present/user/writable и не ставит NX. `madvise` кадр не отдаёт.
//! `fsync` и `fdatasync` пишут грязный образ файла и оставляют его в fd.
//! Канал, сокет, консоль и epoll — `EINVAL`. `flock` берёт блокировку
//! открытого описания: второе открытие того же файла конфликтует, `dup`
//! и fork делят её, последнее закрытие снимает. Чтение и запись её не смотрят.
//! `F_GETLK`, `F_SETLK` и `F_SETLKW` берут advisory-замок диапазона байт за
//! таблицей fd. Тот же владелец свой диапазон меняет, чужой конфликт —
//! `EAGAIN`, `F_SETLKW` ждёт. Любое `close` этого файла снимает все замки
//! владельца, fork их не копирует. `flock` эти замки не видит. Канал, сокет,
//! консоль и epoll — `EINVAL`.
//! `F_OFD_GETLK`, `F_OFD_SETLK` и `F_OFD_SETLKW` держат тот же список за
//! открытым описанием. `dup` и fork его делят и не конфликтуют, второе
//! открытие конфликтует, снимает последнее закрытие. С POSIX-замком
//! конфликтует. `F_GETLK` такого замка пишет `l_pid` -1, ненулевой `l_pid`
//! запроса — `EINVAL`. `F_OFD_SETLKW` ждёт. `flock` его не видит.
//! `fallocate` занимает байты диапазона. Режим 0 растит файл нулями и на ext2
//! берёт под них блоки: дыра перед диапазоном остаётся дырой. `KEEP_SIZE`
//! размер не меняет, диапазон за концом файла — `EOPNOTSUPP`. `PUNCH_HOLE`
//! вместе с `KEEP_SIZE` зануляет байты внутри файла и размер не меняет.
//! Другой режим — `EOPNOTSUPP`.
//! `sendfile` копирует байты читаемого файла в файл, канал, сокет или консоль.
//! Без указателя смещения двигается позиция входа, с указателем — нет.
//! Канал, сокет и каталог с указателем — `ESPIPE`. `O_APPEND` у файла-приёмника —
//! `EINVAL`. Из каталога, канала и сокета байты не читаются.
//! `splice` переносит байты, только если хотя бы один конец — канал.
//! Файл и канал копируются в обе стороны, два разных канала — тоже.
//! Сокет, консоль, каталог и epoll не копируются: `EINVAL`.
//! `O_APPEND` у файла-приёмника — `EINVAL`. Длина 0 — успех до проверки флагов.
//! `copy_file_range` копирует байты только между двумя обычными файлами.
//! Каталог — `EISDIR` раньше канала, сокета, консоли и epoll (`EINVAL`).
//! `O_APPEND` у приёмника — `EBADF`. Ненулевой флаг — `EINVAL` после обоих fd.
//! Длина 0 не успех заранее. Наложение одного файла — `EINVAL`.
//! За концом файла — 0 и смещения стоят. Позиция приёмника на 1 МиБ — `EFBIG`.
//! `O_SYNC` и `O_DSYNC` у обычного файла пишут грязный образ до возврата из
//! записи, как `fsync`, и оставляют его в fd. Ошибка сброса заменяет длину.
//! Длина 0, `EFBIG` и чтение образ не сбрасывают. `F_SETFL` эти биты не
//! принимает. `O_DIRECT` по-прежнему не обещан.
//! `F_SETFL` хранит `O_APPEND` у файла и `O_NONBLOCK` у описания. Чужой бит —
//! `EINVAL` до поиска fd. `O_APPEND` на канале, сокете, консоли, каталоге и
//! epoll — `EINVAL`. Канал с `O_NONBLOCK` отдаёт `EAGAIN`, когда читать нечего
//! или писать некуда. `pipe2` принимает `O_NONBLOCK` и `O_CLOEXEC`. Пустая
//! консоль с этим флагом — `EAGAIN`. `epoll_wait` ждёт по своему таймауту.
//! `membarrier` `QUERY` возвращает только `GLOBAL`. `GLOBAL` барьером IPI
//! проходит каждый другой поднятый CPU. Другая команда и ненулевые флаги —
//! `EINVAL`. Молчание IPI — `EAGAIN`, не успех.
//! `futex WAIT/WAKE` будит ждущих.
//! `sched_setaffinity` хранит маску целиком. x2APIC есть.
//! `link` на ext2 — второе имя того же inode. Каталог — `EPERM`,
//! счётчик 65535 — `EMLINK`, ext4 — `EROFS`, ramdisk — `EOPNOTSUPP`.
//! `truncate` и `ftruncate` ставят длину. Каталог по пути — `EISDIR`,
//! отрицательная длина — `EINVAL`, не файл для записи у `ftruncate` —
//! `EINVAL`. Дыра ext2 читается нулями. Грязный образ fd укорачивается
//! или дополняется нулями, чтобы `close` не вернул старый хвост.
//! `symlink` создаёт inode ссылки. Короткая цель лежит в `i_block`, длинная —
//! в блоках. `readlink` цель читает и по ссылке не идёт. Промежуточный
//! компонент пути разворачивается всегда; последний — у `stat`, `open`,
//! `truncate`, `chmod`, `chdir` и `execve`. Цикл из 40 переходов — `ELOOP`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use spin::Mutex;

use crate::syscall::FRAME;
use crate::task;

// ---- errno (возврат как -errno) ----

macro_rules! errno {
    ($($name:ident = $val:expr),* $(,)?) => {$(
        pub const $name: u64 = (-($val as i64)) as u64;
    )*};
}
errno! {
    EPERM = 1, ENOENT = 2, ESRCH = 3, EINTR = 4, EIO = 5, ENOMEM = 12, EFAULT = 14,
    EBUSY = 16, EEXIST = 17, ENODEV = 19, ENOTDIR = 20, EISDIR = 21,
    EINVAL = 22, ENFILE = 23, EMFILE = 24, ENOTTY = 25, EFBIG = 27,
    ENOSPC = 28, ESPIPE = 29, EROFS = 30, EMLINK = 31, EPIPE = 32,
    ERANGE = 34, ENOSYS = 38, ENOTEMPTY = 39, ELOOP = 40, EWOULDBLOCK = 11,
    E2BIG = 7, ENOEXEC = 8, EAGAIN = 11, EDESTADDRREQ = 89, EMSGSIZE = 90,
    ENOPROTOOPT = 92, EPROTONOSUPPORT = 93, EAFNOSUPPORT = 97, EADDRINUSE = 98,
    EADDRNOTAVAIL = 99, ENETDOWN = 100, EOPNOTSUPP = 95, EOVERFLOW = 75,
}

/// Больше этого за один read/write не копируем: иначе длина из syscall
/// заставляет ядро выделить гигантский буфер.
const MAX_IO: usize = 8 * 1024 * 1024;

fn u_read(addr: u64, buf: &mut [u8]) -> bool {
    task::user_read(addr, buf)
}

fn u_write(addr: u64, buf: &[u8]) -> bool {
    task::user_write(addr, buf)
}

fn copy_from_user(addr: u64, len: usize) -> Option<Vec<u8>> {
    if len > MAX_IO {
        return None;
    }
    let mut buf = Vec::new();
    if buf.try_reserve_exact(len).is_err() {
        return None;
    }
    buf.resize(len, 0);
    if !u_read(addr, &mut buf) {
        return None;
    }
    Some(buf)
}

// ---- Дескрипторы файлов ----

/// Состояние одного открытого описания. `dup` и fork клонируют `Arc`.
/// `mode` — `flock`. `id` — владелец замков `F_OFD_*`, из того же счётчика,
/// что номер таблицы fd, поэтому с ним не совпадает. Последний `drop`
/// снимает замки этого описания и только их.
pub struct Ofd {
    mode: AtomicU8,
    id: u64,
}

impl Drop for Ofd {
    fn drop(&mut self) {
        // Список берётся отдельно: под ним эту структуру не ронять.
        posix_drop_owner(self.id);
    }
}

pub(crate) fn fresh_ofd() -> Arc<Ofd> {
    Arc::new(Ofd {
        mode: AtomicU8::new(0),
        id: NEXT_POSIX_OWNER.fetch_add(1, Ordering::Relaxed),
    })
}

pub(crate) fn fd_ofd_id(fd: &Fd) -> Option<u64> {
    match fd {
        Fd::File { ofd, .. } | Fd::Dir { ofd, .. } | Fd::Console { ofd, .. } => Some(ofd.id),
        _ => None,
    }
}

/// Дескриптор открытого файла задачи.
#[derive(Clone)]
pub enum Fd {
    /// Консоль: fd 0 — клавиатура, fd 1/2 — вывод. Без `O_NONBLOCK` чтение
    /// ждёт байт. С флагом пустая очередь — `EAGAIN`.
    Console {
        writable: bool,
        nonblock: bool,
        ofd: Arc<Ofd>,
    },
    /// Файл RFS2. Запись буферизуется в `dirty` и сбрасывается при close
    /// (create-or-replace целиком). Ненулевой `sync` пишет тот же образ ещё
    /// до возврата из записи. accmode: 0 = RDONLY, 1 = WRONLY, 2 = RDWR.
    /// `O_NONBLOCK` только сообщается: чтение файла не ждёт.
    File {
        name: String,
        offset: u64,
        accmode: u8,
        append: bool,
        /// Биты `O_DSYNC` и `__O_SYNC`. Ноль — сброс только при close.
        sync: u64,
        nonblock: bool,
        dirty: Option<Vec<u8>>,
        ofd: Arc<Ofd>,
    },
    /// Каталог (синтетический): читается через getdents64.
    /// `O_NONBLOCK` только сообщается: getdents не ждёт.
    Dir {
        prefix: String,
        idx: usize,
        nonblock: bool,
        ofd: Arc<Ofd>,
    },
    /// Канал pipe.
    Pipe { id: usize, writable: bool },
    /// UDP-сокет `AF_INET`. `id` — слот в `net`.
    Udp { id: usize },
    /// TCP на петле `127.0.0.0/8`. Проводного TCP нет.
    Tcp { id: usize },
    /// UDP `AF_INET6`. `id` — слот в `net6`. Только петля `::1`.
    Udp6 { id: usize },
    /// TCP `AF_INET6`. `id` — слот в `net6`. Только петля `::1`.
    Tcp6 { id: usize },
    /// `AF_NETLINK` / `NETLINK_ROUTE`. Дамп интерфейсов и адресов, без групп.
    Nl { id: usize },
    /// Набор epoll. `id` — слот в `EPOLLS`. Интерес хранит номер fd, не описание.
    Epoll { id: usize },
}

impl Fd {
    pub fn console(writable: bool) -> Fd {
        Fd::Console {
            writable,
            nonblock: false,
            ofd: fresh_ofd(),
        }
    }

    /// Копия для fork (pipe-канал: +1 ссылка на конец).
    pub fn clone_fd(&self) -> Fd {
        match self {
            Fd::Pipe { id, writable } => {
                pipe_chan_add_ref(*id, *writable);
                Fd::Pipe { id: *id, writable: *writable }
            }
            Fd::Udp { id } => {
                crate::net::udp_addref(*id);
                Fd::Udp { id: *id }
            }
            Fd::Tcp { id } => {
                crate::net::tcp_addref(*id);
                Fd::Tcp { id: *id }
            }
            Fd::Udp6 { id } => {
                crate::net6::udp_addref(*id);
                Fd::Udp6 { id: *id }
            }
            Fd::Tcp6 { id } => {
                crate::net6::tcp_addref(*id);
                Fd::Tcp6 { id: *id }
            }
            Fd::Nl { id } => {
                crate::netlink::addref(*id);
                Fd::Nl { id: *id }
            }
            Fd::Epoll { id } => {
                epoll_addref(*id);
                Fd::Epoll { id: *id }
            }
            other => other.clone(),
        }
    }
}

/// Таблица дескрипторов одной задачи, не больше 64 номеров.
/// Бит `cloexec` — `FD_CLOEXEC` этого номера.
/// `owner` — владелец POSIX-замков `fcntl`. `CLONE_FILES` делит таблицу
/// и владельца. fork получает новый номер и замки не копирует.
pub struct Fds {
    v: Vec<Option<Fd>>,
    cloexec: u64,
    owner: u64,
}

/// 0 не выдаём: `finish_close` с владельцем 0 замки не трогает.
static NEXT_POSIX_OWNER: AtomicU64 = AtomicU64::new(1);

impl Fds {
    pub fn new(v: Vec<Option<Fd>>) -> Self {
        Self {
            v,
            cloexec: 0,
            owner: NEXT_POSIX_OWNER.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Fork без `CLONE_FILES`. Биты копируются. pipe, сокет и epoll
    /// получают ещё одну ссылку, как `clone_fd`. POSIX-замки не копируются:
    /// у ребёнка свой `owner`.
    pub fn clone_for_fork(&self) -> Self {
        Self {
            v: self
                .v
                .iter()
                .map(|f| f.as_ref().map(|f| f.clone_fd()))
                .collect(),
            cloexec: self.cloexec,
            owner: NEXT_POSIX_OWNER.fetch_add(1, Ordering::Relaxed),
        }
    }

    pub(crate) fn lock_owner(&self) -> u64 {
        self.owner
    }

    pub fn set_cloexec(&mut self, fd: u64, on: bool) {
        if fd >= 64 {
            return;
        }
        let bit = 1u64 << (fd as u32);
        if on {
            self.cloexec |= bit;
        } else {
            self.cloexec &= !bit;
        }
    }

    pub fn is_cloexec(&self, fd: u64) -> bool {
        fd < 64 && self.cloexec & (1u64 << (fd as u32)) != 0
    }

    pub fn cloexec_bits(&self) -> u64 {
        self.cloexec
    }
}

impl Deref for Fds {
    type Target = Vec<Option<Fd>>;
    fn deref(&self) -> &Self::Target {
        &self.v
    }
}

impl DerefMut for Fds {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.v
    }
}

impl Drop for Fds {
    fn drop(&mut self) {
        // Таблица доживает до `wait`: exit сам fd не закрывает. Остаток
        // замков этого владельца снимаем здесь, чтобы они не висели вечно.
        posix_drop_owner(self.owner);
    }
}

fn alloc_fd(slot: &mut Option<Fd>, fds: &mut Fds, cloexec: bool) -> u64 {
    if let Some(i) = fds.iter().position(|f| f.is_none()) {
        fds[i] = slot.take();
        fds.set_cloexec(i as u64, cloexec);
        return i as u64;
    }
    if fds.len() >= 64 {
        return EMFILE;
    }
    fds.push(slot.take());
    let i = (fds.len() - 1) as u64;
    fds.set_cloexec(i, cloexec);
    i
}

fn with_current_fds<R>(f: impl FnOnce(&mut Fds) -> R) -> Result<R, u64> {
    let fds = task::with_current_task(|t| t.fds.clone())
        .ok_or(EPERM)?;
    let mut guard = fds.lock();
    Ok(f(&mut guard))
}

/// Выполнить операцию с дескриптором (под локом таблицы fd).
fn with_fd<R>(fd: u64, f: impl FnOnce(&mut Fd) -> R) -> Result<R, u64> {
    with_current_fds(|fds| match fds.get_mut(fd as usize).and_then(|x| x.as_mut()) {
        Some(fdo) => Ok(f(fdo)),
        None => Err(EBADF),
    })?
}

const EBADF: u64 = (-(9i64)) as u64;

// ---- Pipes ----

const PIPE_CAP: usize = 64 * 1024;

struct PipeChan {
    ring: Box<[u8; PIPE_CAP]>,
    head: usize,
    len: usize,
    readers: usize,
    writers: usize,
    /// `O_NONBLOCK` конца чтения. Общий для dup этого конца.
    read_nb: bool,
    /// `O_NONBLOCK` конца записи. Общий для dup этого конца.
    write_nb: bool,
    /// `flock` конца чтения. Общий для всех dup этого конца.
    read_flock: u8,
    /// `flock` конца записи. Другой конец — другое описание того же канала.
    write_flock: u8,
}

static PIPES: Mutex<Vec<Option<PipeChan>>> = Mutex::new(Vec::new());

fn pipe_chan_add_ref(id: usize, writable: bool) {
    let mut pipes = PIPES.lock();
    if let Some(Some(p)) = pipes.get_mut(id) {
        if writable {
            p.writers += 1;
        } else {
            p.readers += 1;
        }
    }
}

fn new_pipe(cloexec: bool, nonblock: bool) -> (u64, u64) {
    let id = {
        let mut pipes = PIPES.lock();
        let chan = PipeChan {
            ring: Box::new([0u8; PIPE_CAP]),
            head: 0,
            len: 0,
            readers: 1,
            writers: 1,
            read_nb: nonblock,
            write_nb: nonblock,
            read_flock: 0,
            write_flock: 0,
        };
        let id = pipes.len();
        pipes.push(Some(chan));
        id
    };
    // Канал уже в таблице. Лок отпускаем до fd: F_GETFL берёт fd, потом канал.
    let r = with_current_fds(|fds| {
        let mut r = Some(Fd::Pipe { id, writable: false });
        let rfd = alloc_fd(&mut r, fds, cloexec);
        let mut w = Some(Fd::Pipe { id, writable: true });
        let wfd = alloc_fd(&mut w, fds, cloexec);
        (rfd, wfd)
    });
    match r {
        Ok(pair) => pair,
        Err(_) => (EMFILE, EMFILE),
    }
}

fn pipe_read(id: usize, buf: &mut [u8]) -> u64 {
    pipe_read_flags(id, buf, false)
}

fn pipe_read_flags(id: usize, buf: &mut [u8], force_nb: bool) -> u64 {
    if buf.is_empty() {
        return 0;
    }
    loop {
        let (n, writers, nb) = {
            let mut pipes = PIPES.lock();
            match pipes.get_mut(id).and_then(|p| p.as_mut()) {
                Some(p) if p.len > 0 => {
                    let n = p.len.min(buf.len());
                    for i in 0..n {
                        buf[i] = p.ring[p.head];
                        p.head = (p.head + 1) % PIPE_CAP;
                    }
                    p.len -= n;
                    (n, p.writers, p.read_nb || force_nb)
                }
                Some(p) => (0, p.writers, p.read_nb || force_nb),
                None => return EPIPE,
            }
        };
        if n > 0 {
            return n as u64;
        }
        if writers == 0 {
            return 0; // EOF
        }
        if nb {
            return EAGAIN;
        }
        if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
            return EINTR;
        }
        x86_64::instructions::hlt(); // ждём писателя (таймер разбудит)
    }
}

fn pipe_write(id: usize, buf: &[u8]) -> u64 {
    pipe_write_flags(id, buf, false)
}

fn pipe_write_flags(id: usize, buf: &[u8], force_nb: bool) -> u64 {
    if buf.is_empty() {
        return 0;
    }
    let mut done = 0;
    while done < buf.len() {
        let (space, readers, nb) = {
            let mut pipes = PIPES.lock();
            match pipes.get_mut(id).and_then(|p| p.as_mut()) {
                Some(p) => (PIPE_CAP - p.len, p.readers, p.write_nb || force_nb),
                None => return EPIPE,
            }
        };
        if readers == 0 {
            return EPIPE;
        }
        if space == 0 {
            if nb {
                return if done == 0 { EAGAIN } else { done as u64 };
            }
            if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                return if done == 0 { EINTR } else { done as u64 };
            }
            x86_64::instructions::hlt();
            continue;
        }
        let mut pipes = PIPES.lock();
        if let Some(Some(p)) = pipes.get_mut(id) {
            let n = space.min(buf.len() - done);
            for i in 0..n {
                let pos = (p.head + p.len) % PIPE_CAP;
                p.ring[pos] = buf[done + i];
                p.len += 1;
            }
            done += n;
        }
    }
    done as u64
}

/// Вернуть байты в начало канала. Место есть, если их только что забрали
/// и никто другой канал не заполнял: `splice` так откатывает короткую запись.
fn pipe_unget(id: usize, bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let mut pipes = PIPES.lock();
    let Some(Some(p)) = pipes.get_mut(id) else {
        return false;
    };
    if bytes.len() > PIPE_CAP - p.len {
        return false;
    }
    for &b in bytes.iter().rev() {
        p.head = (p.head + PIPE_CAP - 1) % PIPE_CAP;
        p.ring[p.head] = b;
        p.len += 1;
    }
    true
}

fn pipe_close_end(id: usize, writable: bool) {
    let mut pipes = PIPES.lock();
    let free = match pipes.get_mut(id).and_then(|p| p.as_mut()) {
        Some(p) => {
            if writable {
                p.writers = p.writers.saturating_sub(1);
                if p.writers == 0 {
                    p.write_flock = 0;
                }
            } else {
                p.readers = p.readers.saturating_sub(1);
                if p.readers == 0 {
                    p.read_flock = 0;
                }
            }
            p.readers == 0 && p.writers == 0
        }
        None => false,
    };
    if free {
        pipes[id] = None;
    }
}

// ---- Ввод-вывод ----

fn console_write(bytes: &[u8]) -> u64 {
    // Serial получает байты как есть (UTF-8 текст рендерится терминалом),
    // на экран — только печатные ASCII и '\n'.
    for &b in bytes {
        use x86_64::instructions::port::Port;
        unsafe { Port::<u8>::new(0x3F8).write(b) };
        if b == b'\n' || (0x20..=0x7e).contains(&b) {
            crate::framebuffer::_print_screen(core::format_args!("{}", b as char));
        }
    }
    bytes.len() as u64
}

/// Блокирующее чтение одного байта из очереди клавиатуры.
/// IF включён (мы после sti в entry): таймер вытесняет задачу,
/// клавиатура пополняет очередь.
fn console_read_byte() -> u8 {
    loop {
        // Лок только на pop: спин с занятой очередью не дал бы IRQ клавиатуры
        // положить байт, если бы IF оставался включён внутри лока.
        if let Some(b) = crate::input::with_input(|q| q.pop()) {
            return b;
        }
        core::hint::spin_loop();
    }
}

// ---- Пути ----

fn task_resolve(path: &str) -> Option<String> {
    crate::fs::resolve(&task::current_cwd(), path)
}

fn fs_err(e: crate::fs::FsError) -> u64 {
    use crate::fs::FsError::*;
    match e {
        NoEnt => ENOENT,
        Exist => EEXIST,
        NotDir => ENOTDIR,
        IsDir => EISDIR,
        NotEmpty => ENOTEMPTY,
        NoSpc => ENOSPC,
        Inval => EINVAL,
        Perm => EPERM,
        Io => EIO,
        RoFs => EROFS,
        NotSup => EOPNOTSUPP,
        Mlink => EMLINK,
        FBig => EFBIG,
        Loop => ELOOP,
        NameTooLong => ENAMETOOLONG,
    }
}

fn walked(path: &str, follow_last: bool) -> Result<String, u64> {
    let Some(canon) = task_resolve(path) else {
        return Err(ENAMETOOLONG);
    };
    crate::fs::walk(&canon, follow_last).map_err(fs_err)
}

// ---- stat ----

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFCHR: u32 = 0o020000;
const S_IFLNK: u32 = 0o120000;

fn fake_ino(name: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in name.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h >> 16 | 1
}

/// struct stat x86_64 (144 байта) в user-буфер. `false` — битый указатель.
fn write_stat(buf: u64, size: u64, mode: u32, nlink: u64, uid: u32, gid: u32) -> bool {
    if buf == 0 {
        return false;
    }
    let now = (crate::interrupts::uptime_ms() / 1000) as u64;
    let mut st = [0u8; 144];
    st[0..8].copy_from_slice(&8u64.to_le_bytes());
    st[8..16].copy_from_slice(&fake_ino("stat").to_le_bytes());
    st[16..24].copy_from_slice(&nlink.to_le_bytes());
    st[24..28].copy_from_slice(&mode.to_le_bytes());
    st[28..32].copy_from_slice(&uid.to_le_bytes());
    st[32..36].copy_from_slice(&gid.to_le_bytes());
    st[48..56].copy_from_slice(&size.to_le_bytes());
    st[56..64].copy_from_slice(&4096u64.to_le_bytes());
    st[64..72].copy_from_slice(&((size + 511) / 512).to_le_bytes());
    for off in [72, 88, 104] {
        st[off..off + 8].copy_from_slice(&now.to_le_bytes());
    }
    u_write(buf, &st)
}

/// (size, mode, nlink, uid, gid). Владелец — из inode ext2, у остальных root.
fn sys_stat_path(path_ptr: u64, buf: u64, follow_last: bool) -> u64 {
    let Some(path) = task::copy_user_cstr(path_ptr, 256) else { return EFAULT };
    let canon = match walked(&path, follow_last) {
        Ok(c) => c,
        Err(e) => return e,
    };
    match stat_of(&canon) {
        Some((sz, mode, nlink, uid, gid)) => {
            if !write_stat(buf, sz, mode, nlink, uid, gid) {
                return EFAULT;
            }
            0
        }
        None => ENOENT,
    }
}

fn stat_of(path: &str) -> Option<(u64, u32, u64, u32, u32)> {
    let mode = crate::fs::mode_of(path)?;
    let (uid, gid) = crate::fs::owner_of(path).unwrap_or((0, 0));
    if crate::fs::is_dir(path) {
        Some((0, mode, crate::fs::nlink_of(path).max(2), uid, gid))
    } else if crate::fs::exists(path) {
        let sz = crate::fs::size_of(path).max(0) as u64;
        Some((sz, mode, crate::fs::nlink_of(path).max(1), uid, gid))
    } else {
        None
    }
}

/// Консоль stat: char device, владелец — текущая задача.
fn write_console_stat(buf: u64) {
    let _ = write_stat(
        buf,
        0,
        S_IFCHR | 0o620,
        1,
        task::cred_euid() as u32,
        task::cred_egid() as u32,
    );
}

/// `membarrier`. `QUERY` (0) отдаёт бит `GLOBAL` (1). Ускоренные, частные
/// и rseq-команды не обещаны. `cpu_id` не читается: флаг `MEMBARRIER_CMD_FLAG_CPU`
/// тоже `EINVAL`.
fn sys_membarrier(cmd: u64, flags: u64, _cpu: u64) -> u64 {
    const QUERY: u64 = 0;
    const GLOBAL: u64 = 1;
    if flags != 0 {
        return EINVAL;
    }
    match cmd {
        QUERY => GLOBAL,
        GLOBAL => {
            if crate::smp::membarrier_global() {
                0
            } else {
                EAGAIN
            }
        }
        _ => EINVAL,
    }
}

// ---- Диспетчер ----

static SEEN_UNKNOWN: Mutex<[u64; 16]> = Mutex::new([u64::MAX; 16]);

/// Главный диспетчер Linux syscall'ов. Аргументы 5 и 6 читаются из фрейма.
#[no_mangle]
pub fn dispatch(nr: u64, a1: u64, a2: u64, a3: u64, a4: u64, frame: *mut u64) -> u64 {
    let a5 = unsafe { *frame.add(FRAME::R8) };
    let a6 = unsafe { *frame.add(FRAME::R9) };
    // До фильтра: иначе строгий seccomp убивает процесс на первом PLT-вызове.
    if nr == task::DL_FIXUP_NR {
        return task::sys_dl_fixup(a1, a2);
    }
    if task::seccomp_kills(nr) {
        // Не ENOSYS: процесс умирает, запрещённый вызов не выполняется.
        task::sys_exit(128 + 9);
    }
    // rseq: syscall из критической секции обрывает её (rip → abort handler).
    task::rseq_syscall_abort(frame);
    match nr {
        0 => sys_read(a1, a2, a3),
        1 => sys_write(a1, a2, a3),
        2 => sys_openat(AT_FDCWD, a1, a2, a3), // open(path, flags, mode)
        3 => sys_close(a1),
        4 => sys_stat_path(a1, a2, true),
        6 => sys_stat_path(a1, a2, false),
        5 => sys_fstat(a1, a2),
        7 => sys_poll(a1, a2, a3),
        213 => {
            // epoll_create(size): аргумент — int. Ноль и минус — EINVAL.
            if (a1 as i32) <= 0 {
                EINVAL
            } else {
                sys_epoll_create(0)
            }
        }
        232 => sys_epoll_wait(a1, a2, a3, a4),
        233 => sys_epoll_ctl(a1, a2, a3, a4),
        // epoll_pwait: как epoll_wait, но с временной маской сигналов.
        281 => sys_epoll_pwait(a1, a2, a3, a4, a5, a6),
        291 => sys_epoll_create(a1),
        8 => sys_lseek(a1, a2 as i64, a3),
        9 => task::sys_mmap(a1, a2, a3, a4, a5, a6),
        10 => task::sys_mprotect(a1, a2, a3),
        11 => task::sys_munmap(a1, a2),
        12 => task::sys_brk(a1),
        13 => crate::signal::sys_rt_sigaction(a1, a2, a3, a4),
        14 => crate::signal::sys_rt_sigprocmask(a1, a2, a3, a4),
        15 => crate::signal::sys_rt_sigreturn(frame),
        16 => sys_ioctl(a1, a2, a3),
        // pread64/pwrite64: смещение целиком в r10 (arg4). r8 — это arg5, не позиция.
        17 => sys_pread(a1, a2, a3, a4),
        18 => sys_pwrite(a1, a2, a3, a4),
        // sendfile64: (out, in, off*, count). NULL — двигать смещение входа.
        40 => sys_sendfile(a1, a2, a3, a4),
        // splice: (in, off_in*, out, off_out*, len, flags). len 0 — успех до флагов.
        275 => sys_splice(a1, a2, a3, a4, a5, a6),
        // copy_file_range: (in, off_in*, out, off_out*, len, flags).
        326 => sys_copy_file_range(a1, a2, a3, a4, a5, a6),
        19 => sys_rwv(a1, a2, a3, false),
        20 => sys_rwv(a1, a2, a3, true),
        21 | 439 => {
            // access / faccessat2. Последняя ссылка разворачивается.
            let Some(path) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let canon = match walked(&path, true) {
                Ok(c) => c,
                Err(e) => return e,
            };
            match stat_of(&canon) {
                Some(_) => 0,
                None => ENOENT,
            }
        }
        22 => sys_pipe(a1, 0),
        293 => sys_pipe(a1, a2),
        23 => sys_select(a1, a2, a3, a4, a5),
        24 => 0, // sched_yield: PIT и так вытесняет
        28 => 0, // madvise: страницы не отдаются
        32 => sys_dup(a1),
        33 => sys_dup2(a1, a2),
        292 => sys_dup3(a1, a2, a3),
        35 => sleep_timespec(a1, a2, false),
        230 => {
            // clock_nanosleep(clockid, flags, req, rem). TIMER_ABSTIME = 1.
            // Часы пока одни: монотонный TSC. При EINTR в rem пишется остаток.
            sleep_timespec(a3, a4, a2 & 1 != 0)
        }
        39 => task::current_tid(),
        41 => sys_socket(a1, a2, a3),
        42 => sys_connect(a1, a2, a3),
        43 => sys_accept(a1, a2, a3, 0),
        288 => sys_accept(a1, a2, a3, a4),
        44 => sys_sendto(a1, a2, a3, a4, a5, a6),
        45 => sys_recvfrom(a1, a2, a3, a4, a5, a6),
        49 => sys_bind(a1, a2, a3),
        50 => sys_listen(a1, a2),
        51 => sys_getsockname(a1, a2, a3),
        52 => sys_getpeername(a1, a2, a3),
        54 => sys_setsockopt(a1, a2, a3, a4, a5),
        55 => sys_getsockopt(a1, a2, a3, a4, a5),
        102 => task::cred_ruid(),
        104 => task::cred_rgid(),
        107 => task::cred_euid(),
        108 => task::cred_egid(),
        105 => task::cred_setuid(a1 as u32),
        106 => task::cred_setgid(a1 as u32),
        157 => task::sys_prctl(a1, a2),
        317 => task::sys_seccomp(a1, a2),
        56 => task::sys_clone(a1, a2, a3, a4, a5, frame),
        57 | 58 => {
            // fork / vfork: clone без флагов
            task::sys_clone(0, 0, 0, 0, 0, frame)
        }
        59 => task::sys_execve(a1, a2, a3, frame),
        60 | 231 => {
            // exit / exit_group
            let _ = task::sys_exit(a1);
        }
        61 => sys_wait4(a1, a2, a3),
        62 => crate::signal::sys_kill(a1, a2),
        // sigqueue: rt 34–64 кладёт значение в siginfo; 1–31 как kill.
        109 => crate::signal::sys_sigqueue(a1, a2, a3),
        63 => sys_uname(a1),
        169 => sys_reboot(a1, a2, a3),
        72 => sys_fcntl(a1, a2, a3),
        73 => sys_flock(a1, a2),
        74 | 75 => sys_fsync(a1),
        76 => sys_truncate(a1, a2),
        77 => sys_ftruncate(a1, a2),
        285 => sys_fallocate(a1, a2, a3, a4),
        78 | 217 => sys_getdents64(a1, a2, a3),
        79 => {
            // getcwd
            let cwd = task::current_cwd();
            let bytes = cwd.as_bytes();
            if a2 < bytes.len() as u64 + 1 {
                return ERANGE;
            }
            let mut tmp = alloc::vec![0u8; bytes.len() + 1];
            tmp[..bytes.len()].copy_from_slice(bytes);
            if !u_write(a1, &tmp) {
                return EFAULT;
            }
            (bytes.len() + 1) as u64
        }
        80 => {
            // chdir. Ссылка на каталог разворачивается.
            let Some(path) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let canon = match walked(&path, true) {
                Ok(c) => c,
                Err(e) => return e,
            };
            if crate::fs::is_dir(&canon) {
                task::set_cwd(canon);
                0
            } else if stat_of(&canon).is_some() {
                ENOTDIR
            } else {
                ENOENT
            }
        }
        82 => {
            // rename
            let Some(old) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let Some(new) = task::copy_user_cstr(a2, 256) else { return EFAULT };
            let o = match walked(&old, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let n = match walked(&new, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            match crate::fs::rename(&o, &n) {
                Ok(()) => 0,
                Err(e) => fs_err(e),
            }
        }
        83 => {
            // mkdir
            let Some(path) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let canon = match walked(&path, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let perm = ((a2 as u32) & 0o777) & !task::current_umask();
            match crate::fs::mkdir_mode(&canon, perm as u16) {
                Ok(()) => 0,
                Err(e) => fs_err(e),
            }
        }
        84 => {
            // rmdir
            let Some(path) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let canon = match walked(&path, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            match crate::fs::rmdir(&canon) {
                Ok(()) => 0,
                Err(e) => fs_err(e),
            }
        }
        85 => {
            // creat(path, mode) = open(WRONLY|CREAT|TRUNC)
            sys_openat(AT_FDCWD, a1, 0x1 | 0x40 | 0x200, a2)
        }
        86 => {
            // link: второе имя того же inode, не копия байтов.
            let Some(old) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let Some(new) = task::copy_user_cstr(a2, 256) else { return EFAULT };
            let o = match walked(&old, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let n = match walked(&new, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            match crate::fs::link(&o, &n) {
                Ok(()) => 0,
                Err(e) => fs_err(e),
            }
        }
        87 => {
            // unlink
            let Some(path) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let canon = match walked(&path, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            match crate::fs::unlink(&canon) {
                Ok(()) => 0,
                Err(e) => fs_err(e),
            }
        }
        88 => {
            // symlink(target, linkpath). Новое имя не разворачивается.
            let Some(target) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let Some(path) = task::copy_user_cstr(a2, 256) else { return EFAULT };
            let canon = match walked(&path, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            match crate::fs::symlink(target.as_bytes(), &canon) {
                Ok(()) => 0,
                Err(e) => fs_err(e),
            }
        }
        89 => {
            // readlink не идёт по последней ссылке.
            let Some(path) = task::copy_user_cstr(a1, 256) else { return EFAULT };
            let canon = match walked(&path, false) {
                Ok(c) => c,
                Err(e) => return e,
            };
            match crate::fs::readlink(&canon) {
                Ok(data) => {
                    let n = data.len().min(a3 as usize);
                    if n > 0 && !u_write(a2, &data[..n]) {
                        return EFAULT;
                    }
                    n as u64
                }
                Err(e) => fs_err(e),
            }
        }
        90 => sys_chmod(a1, a2),
        91 => sys_fchmod(a1, a2),
        95 => {
            // umask
            task::swap_umask(a1 as u32) as u64
        }
        96 => {
            // gettimeofday. NULL tv — успех без записи.
            if a1 == 0 {
                return 0;
            }
            let ms = crate::interrupts::uptime_ms();
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&(ms / 1000).to_le_bytes());
            raw[8..16].copy_from_slice(&(((ms % 1000) * 1_000_000).to_le_bytes()));
            if !u_write(a1, &raw) {
                return EFAULT;
            }
            0
        }
        97 | 302 => {
            // getrlimit / prlimit64: всё безлимитно
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
            raw[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            if nr == 97 && a2 != 0 && !u_write(a2, &raw) {
                return EFAULT;
            }
            if nr == 302 && a4 != 0 && !u_write(a4, &raw) {
                return EFAULT;
            }
            0
        }
        99 => {
            // sysinfo
            if a1 != 0 {
                let mut buf = [0u8; 112];
                let up = (crate::interrupts::uptime_ms() / 1000).to_le_bytes();
                buf[0..8].copy_from_slice(&up);
                buf[32..40].copy_from_slice(&(64u64 << 20).to_le_bytes()); // totalram
                buf[80..82].copy_from_slice(&1u16.to_le_bytes()); // procs
                buf[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
                if !u_write(a1, &buf) {
                    return EFAULT;
                }
            }
            0
        }
        100 => crate::interrupts::TICKS.load(Ordering::Relaxed) as u64, // times
        110 => task::current_ppid(),
        158 => task::sys_arch_prctl(a1, a2),
        186 => task::current_tid(), // gettid
        202 => sys_futex(a1, a2, a3, a4, a5, a6),
        203 => task::sys_sched_setaffinity(a1, a2, a3),
        204 => task::sys_sched_getaffinity(a1, a2, a3),
        309 => task::sys_getcpu(a1, a2),
        218 => {
            // set_tid_address
            task::with_current_task(|t| t.clear_tid = a1);
            task::current_tid()
        }
        228 => {
            // CLOCK_REALTIME (0) — UTC с RTC. Остальные id, которые мы принимаем, — TSC.
            let ns = if a1 == 0 {
                crate::time::realtime_ns()
            } else {
                crate::time::monotonic_ns()
            };
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
            raw[8..16].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
            if !u_write(a2, &raw) {
                return EFAULT;
            }
            0
        }
        257 => sys_openat(a1, a2, a3, a4),
        262 => sys_newfstatat(a1, a2, a3, a4),
        273 | 274 => 0, // set/get_robust_list
        318 => {
            // getrandom: xorshift от RDTSC (не криптостойко, для pointer guard хватает)
            if a1 == 0 || a2 == 0 {
                return EINVAL;
            }
            if a2 as usize > MAX_IO {
                return EFAULT;
            }
            let mut s = unsafe { core::arch::x86_64::_rdtsc() } | 1;
            let mut done = 0usize;
            let total = a2 as usize;
            while done < total {
                let n = (total - done).min(256);
                let mut tmp = [0u8; 256];
                for b in tmp.iter_mut().take(n) {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    *b = s as u8;
                }
                if !u_write(a1 + done as u64, &tmp[..n]) {
                    return EFAULT;
                }
                done += n;
            }
            a2
        }
        324 => sys_membarrier(a1, a2, a3),
        332 => sys_statx(a1, a2, a3, a4, a5),
        334 => task::sys_rseq(a1, a2, a3, a4),
        1000 => {
            // rudra-specific: дамп задач в serial+экран (команда ps).
            task::debug_dump();
            0
        }
        1001 => {
            // rudra-specific: поднять IPv4 по DHCP (сеть поднята ли — проверяется).
            // Для тестов и ручного bring-up; сама загрузка DHCP не запрашивает.
            match crate::net::dhcp() {
                Ok(ip) => u64::from(ip),
                Err(_) => u64::MAX,
            }
        }
        _ => {
            // Неизвестный syscall: логируем один раз на номер, ENOSYS.
            let mut seen = SEEN_UNKNOWN.lock();
            if !seen.contains(&nr) {
                let slot = seen.iter().position(|&x| x == u64::MAX).unwrap_or(0);
                seen[slot] = nr;
                crate::serial_println!(
                    "[linux] unknown syscall {} args {:#x},{:#x},{:#x},{:#x}",
                    nr, a1, a2, a3, a4
                );
            }
            ENOSYS
        }
    }
}

const ENAMETOOLONG: u64 = (-(36i64)) as u64;
const AT_FDCWD: u64 = (-100i64) as u64;

fn sleep_timespec(ptr: u64, rem: u64, absolute: bool) -> u64 {
    let mut raw = [0u8; 16];
    if !u_read(ptr, &mut raw) {
        return EFAULT;
    }
    let sec = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let nsec = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    if nsec >= 1_000_000_000 {
        return EINVAL;
    }
    let span = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
    let deadline = if absolute {
        span
    } else {
        crate::time::monotonic_ns().saturating_add(span)
    };
    while crate::time::monotonic_ns() < deadline {
        if crate::signal::pending_interrupts() {
            return sleep_interrupted(deadline, rem);
        }
        let left = deadline - crate::time::monotonic_ns();
        // Короткий хвост докручиваем по TSC, не дожидаясь тика планировщика.
        if left > 2_000_000 && x86_64::instructions::interrupts::are_enabled() {
            x86_64::instructions::hlt();
        } else {
            core::hint::spin_loop();
        }
    }
    0
}

fn sleep_interrupted(deadline: u64, rem: u64) -> u64 {
    let now = crate::time::monotonic_ns();
    let left = deadline.saturating_sub(now);
    if rem != 0 {
        let sec = left / 1_000_000_000;
        let nsec = left % 1_000_000_000;
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&sec.to_le_bytes());
        raw[8..16].copy_from_slice(&nsec.to_le_bytes());
        if !u_write(rem, &raw) {
            return EFAULT;
        }
    }
    EINTR
}

fn neg_err(e: i32) -> u64 {
    (-(e as i64)) as u64
}

fn udp_id(fd: u64) -> Result<usize, u64> {
    match sock_kind(fd)? {
        SockKind::Udp(id) => Ok(id),
        SockKind::Tcp(_) | SockKind::Udp6(_) | SockKind::Tcp6(_) | SockKind::Nl(_) => Err(ENOTSOCK),
    }
}

#[derive(Clone, Copy)]
enum SockKind {
    Udp(usize),
    Tcp(usize),
    Udp6(usize),
    Tcp6(usize),
    Nl(usize),
}

fn sock_kind(fd: u64) -> Result<SockKind, u64> {
    match with_fd(fd, |f| match f {
        Fd::Udp { id } => Ok(SockKind::Udp(*id)),
        Fd::Tcp { id } => Ok(SockKind::Tcp(*id)),
        Fd::Udp6 { id } => Ok(SockKind::Udp6(*id)),
        Fd::Tcp6 { id } => Ok(SockKind::Tcp6(*id)),
        Fd::Nl { id } => Ok(SockKind::Nl(*id)),
        _ => Err(ENOTSOCK),
    }) {
        Ok(inner) => inner,
        Err(e) => Err(e),
    }
}

const ENOTSOCK: u64 = (-(88i64)) as u64;

fn read_sockaddr_in(ptr: u64, len: u64) -> Result<(u32, u16), u64> {
    if len < 16 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 16];
    if !u_read(ptr, &mut raw) {
        return Err(EFAULT);
    }
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family != 2 {
        return Err(EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let addr = u32::from_be_bytes(raw[4..8].try_into().unwrap());
    Ok((addr, port))
}

fn write_sockaddr_in(ptr: u64, len_ptr: u64, addr: u32, port: u16) -> Result<(), u64> {
    if ptr == 0 {
        return Ok(());
    }
    let mut raw = [0u8; 16];
    raw[0..2].copy_from_slice(&2u16.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[4..8].copy_from_slice(&addr.to_be_bytes());
    if !u_write(ptr, &raw) {
        return Err(EFAULT);
    }
    if len_ptr != 0 && !u_write(len_ptr, &16u32.to_le_bytes()) {
        return Err(EFAULT);
    }
    Ok(())
}

fn read_sockaddr_in6(ptr: u64, len: u64) -> Result<([u8; 16], u16), u64> {
    if len < 28 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 28];
    if !u_read(ptr, &mut raw) {
        return Err(EFAULT);
    }
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family != 10 {
        return Err(EAFNOSUPPORT);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&raw[8..24]);
    Ok((addr, port))
}

fn write_sockaddr_in6(ptr: u64, len_ptr: u64, addr: [u8; 16], port: u16) -> Result<(), u64> {
    if ptr == 0 {
        return Ok(());
    }
    let mut raw = [0u8; 28];
    raw[0..2].copy_from_slice(&10u16.to_le_bytes());
    raw[2..4].copy_from_slice(&port.to_be_bytes());
    raw[8..24].copy_from_slice(&addr);
    if !u_write(ptr, &raw) {
        return Err(EFAULT);
    }
    if len_ptr != 0 && !u_write(len_ptr, &28u32.to_le_bytes()) {
        return Err(EFAULT);
    }
    Ok(())
}

fn read_sockaddr_nl(ptr: u64, len: u64) -> Result<[u8; 12], u64> {
    if len < 12 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 12];
    if !u_read(ptr, &mut raw) {
        return Err(EFAULT);
    }
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family != 16 {
        return Err(EAFNOSUPPORT);
    }
    Ok(raw)
}

fn write_sockaddr_nl(ptr: u64, len_ptr: u64, pid: u32) -> Result<(), u64> {
    if ptr == 0 {
        return Ok(());
    }
    let mut raw = [0u8; 12];
    raw[0..2].copy_from_slice(&16u16.to_le_bytes());
    raw[4..8].copy_from_slice(&pid.to_le_bytes());
    if !u_write(ptr, &raw) {
        return Err(EFAULT);
    }
    if len_ptr != 0 && !u_write(len_ptr, &12u32.to_le_bytes()) {
        return Err(EFAULT);
    }
    Ok(())
}

fn nl_send(id: usize, buf: u64, len: u64, dest: u64, destlen: u64) -> u64 {
    if len as usize > MAX_IO {
        return EFAULT;
    }
    if len as usize > crate::netlink::REQ_MAX {
        return EMSGSIZE;
    }
    let bytes = if len == 0 {
        Vec::new()
    } else {
        let Some(b) = copy_from_user(buf, len as usize) else {
            return EFAULT;
        };
        b
    };
    let dest_pid = if dest == 0 {
        None
    } else {
        let raw = match read_sockaddr_nl(dest, destlen) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let groups = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if groups != 0 {
            return EOPNOTSUPP;
        }
        Some(u32::from_le_bytes(raw[4..8].try_into().unwrap()))
    };
    match crate::netlink::send(id, &bytes, dest_pid) {
        Ok(n) => n as u64,
        Err(e) => neg_err(e),
    }
}

fn nl_recv(id: usize, buf: u64, len: u64, src: u64, srclen: u64) -> u64 {
    if buf == 0 || len == 0 {
        return 0;
    }
    if len as usize > MAX_IO {
        return EFAULT;
    }
    let cap = (len as usize).min(8192);
    let mut tmp = alloc::vec![0u8; cap];
    let nonblock = crate::netlink::nonblock(id);
    loop {
        match crate::netlink::recv(id, &mut tmp) {
            Ok(n) => {
                if n > 0 && !u_write(buf, &tmp[..n]) {
                    return EFAULT;
                }
                if let Err(e) = write_sockaddr_nl(src, srclen, 0) {
                    return e;
                }
                return n as u64;
            }
            Err(crate::netlink::EAGAIN) if !nonblock => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return EINTR;
                }
                // Ответ уже лежит в очереди сокета: кадры сети здесь ни при чём.
                x86_64::instructions::hlt();
            }
            Err(e) => return neg_err(e),
        }
    }
}

fn sys_socket(domain: u64, typ: u64, proto: u64) -> u64 {
    const SOCK_DGRAM: u64 = 2;
    const SOCK_RAW: u64 = 3;
    const SOCK_NONBLOCK: u64 = 0x800;
    const SOCK_CLOEXEC: u64 = 0x80000;
    const SOCK_STREAM: u64 = 1;
    let flags = typ & (SOCK_NONBLOCK | SOCK_CLOEXEC);
    let kind = typ & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    let nonblock = flags & SOCK_NONBLOCK != 0;
    let cloexec = flags & SOCK_CLOEXEC != 0;
    // AF_INET, AF_INET6 и AF_NETLINK (только NETLINK_ROUTE).
    let (id, slot_fd) = if domain == 16 {
        if kind != SOCK_DGRAM && kind != SOCK_RAW {
            return EPROTONOSUPPORT;
        }
        let proto32 = u32::try_from(proto).unwrap_or(1);
        match crate::netlink::open(kind as u8, proto32, nonblock) {
            Ok(id) => (id, Fd::Nl { id }),
            Err(e) => return neg_err(e),
        }
    } else if domain == 2 || domain == 10 {
        let v6 = domain == 10;
        if kind == SOCK_STREAM {
            if proto != 0 && proto != 6 {
                return EPROTONOSUPPORT;
            }
            if v6 {
                match crate::net6::tcp_open(nonblock) {
                    Ok(id) => (id, Fd::Tcp6 { id }),
                    Err(e) => return neg_err(e),
                }
            } else {
                match crate::net::tcp_open(nonblock) {
                    Ok(id) => (id, Fd::Tcp { id }),
                    Err(e) => return neg_err(e),
                }
            }
        } else if kind == SOCK_DGRAM {
            if proto != 0 && proto != 17 {
                return EPROTONOSUPPORT;
            }
            if v6 {
                match crate::net6::udp_open(nonblock) {
                    Ok(id) => (id, Fd::Udp6 { id }),
                    Err(e) => return neg_err(e),
                }
            } else {
                match crate::net::udp_open(nonblock) {
                    Ok(id) => (id, Fd::Udp { id }),
                    Err(e) => return neg_err(e),
                }
            }
        } else {
            return EPROTONOSUPPORT;
        }
    } else {
        return EAFNOSUPPORT;
    };
    let id_close = id;
    let mut slot = Some(slot_fd);
    match with_current_fds(|fds| alloc_fd(&mut slot, fds, cloexec)) {
        Ok(fd) if fd == EMFILE => {
            close_new_sock(&slot, id_close);
            EMFILE
        }
        Ok(fd) => fd,
        Err(e) => {
            close_new_sock(&slot, id_close);
            e
        }
    }
}

fn close_new_sock(slot: &Option<Fd>, id: usize) {
    match slot {
        Some(Fd::Tcp { .. }) => crate::net::tcp_close(id),
        Some(Fd::Udp { .. }) => crate::net::udp_close(id),
        Some(Fd::Tcp6 { .. }) => crate::net6::tcp_close(id),
        Some(Fd::Udp6 { .. }) => crate::net6::udp_close(id),
        Some(Fd::Nl { .. }) => crate::netlink::close(id),
        _ => {}
    }
}

fn sys_bind(fd: u64, addr: u64, len: u64) -> u64 {
    let kind = match sock_kind(fd) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let r = match kind {
        SockKind::Udp(id) => {
            let (ip, port) = match read_sockaddr_in(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::net::udp_bind(id, ip, port)
        }
        SockKind::Tcp(id) => {
            let (ip, port) = match read_sockaddr_in(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::net::tcp_bind(id, ip, port)
        }
        SockKind::Udp6(id) => {
            let (ip, port) = match read_sockaddr_in6(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::net6::udp_bind(id, ip, port)
        }
        SockKind::Tcp6(id) => {
            let (ip, port) = match read_sockaddr_in6(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::net6::tcp_bind(id, ip, port)
        }
        SockKind::Nl(id) => {
            let sa = match read_sockaddr_nl(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::netlink::bind(id, &sa)
        }
    };
    match r {
        Ok(()) => 0,
        Err(e) => neg_err(e),
    }
}

fn sys_listen(fd: u64, backlog: u64) -> u64 {
    let kind = match sock_kind(fd) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let r = match kind {
        SockKind::Tcp(id) => crate::net::tcp_listen(id, backlog),
        SockKind::Tcp6(id) => crate::net6::tcp_listen(id, backlog),
        SockKind::Udp(_) | SockKind::Udp6(_) | SockKind::Nl(_) => return EOPNOTSUPP,
    };
    match r {
        Ok(()) => 0,
        Err(e) => neg_err(e),
    }
}

fn sys_accept(fd: u64, addr: u64, len: u64, flags: u64) -> u64 {
    const SOCK_NONBLOCK: u64 = 0x800;
    const SOCK_CLOEXEC: u64 = 0x80000;
    // Linux смотрит флаги раньше fd: чужой бит не снимает соединение с очереди.
    if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
        return EINVAL;
    }
    let kind = match sock_kind(fd) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let (id, v6) = match kind {
        SockKind::Tcp(id) => (id, false),
        SockKind::Tcp6(id) => (id, true),
        SockKind::Udp(_) | SockKind::Udp6(_) | SockKind::Nl(_) => return EOPNOTSUPP,
    };
    // Блокирует ли сам accept — флаг слушателя. Ребёнок его не наследует.
    let nonblock = if v6 {
        crate::net6::tcp_nonblock(id)
    } else {
        crate::net::tcp_nonblock(id)
    };
    let child_nonblock = flags & SOCK_NONBLOCK != 0;
    let cloexec = flags & SOCK_CLOEXEC != 0;
    loop {
        let accepted = if v6 {
            match crate::net6::tcp_accept(id) {
                Ok((child, ip, port)) => Ok((child, Err((ip, port)))),
                Err(e) => Err(e),
            }
        } else {
            match crate::net::tcp_accept(id) {
                Ok((child, ip, port)) => Ok((child, Ok((ip, port)))),
                Err(e) => Err(e),
            }
        };
        match accepted {
            Ok((child, peer)) => {
                if child_nonblock {
                    let rc = if v6 {
                        crate::net6::tcp_set_nonblock(child, true)
                    } else {
                        crate::net::tcp_set_nonblock(child, true)
                    };
                    if let Err(e) = rc {
                        if v6 {
                            crate::net6::tcp_close(child);
                        } else {
                            crate::net::tcp_close(child);
                        }
                        return neg_err(e);
                    }
                }
                let mut slot = Some(if v6 {
                    Fd::Tcp6 { id: child }
                } else {
                    Fd::Tcp { id: child }
                });
                match with_current_fds(|fds| alloc_fd(&mut slot, fds, cloexec)) {
                    Ok(nfd) if nfd == EMFILE => {
                        if v6 {
                            crate::net6::tcp_close(child);
                        } else {
                            crate::net::tcp_close(child);
                        }
                        return EMFILE;
                    }
                    Ok(nfd) => {
                        let wrote = match peer {
                            Ok((ip, port)) => write_sockaddr_in(addr, len, ip, port),
                            Err((ip, port)) => write_sockaddr_in6(addr, len, ip, port),
                        };
                        if let Err(e) = wrote {
                            if v6 {
                                crate::net6::tcp_close(child);
                            } else {
                                crate::net::tcp_close(child);
                            }
                            let _ = with_current_fds(|fds| {
                                if (nfd as usize) < fds.len() {
                                    fds.set_cloexec(nfd, false);
                                    fds[nfd as usize] = None;
                                }
                            });
                            return e;
                        }
                        return nfd;
                    }
                    Err(e) => {
                        if v6 {
                            crate::net6::tcp_close(child);
                        } else {
                            crate::net::tcp_close(child);
                        }
                        return e;
                    }
                }
            }
            Err(crate::net::EAGAIN) if !nonblock => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return EINTR;
                }
                // Проводной клиент приходит кадром: качаем сами.
                crate::net::pump();
                x86_64::instructions::hlt();
            }
            Err(e) => return neg_err(e),
        }
    }
}

fn sys_connect(fd: u64, addr: u64, len: u64) -> u64 {
    let kind = match sock_kind(fd) {
        Ok(k) => k,
        Err(e) => return e,
    };
    let r = match kind {
        SockKind::Udp(id) => {
            let (ip, port) = match read_sockaddr_in(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::net::udp_connect(id, ip, port)
        }
        SockKind::Tcp(id) => {
            let (ip, port) = match read_sockaddr_in(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::net::tcp_connect(id, ip, port)
        }
        SockKind::Udp6(id) => {
            let (ip, port) = match read_sockaddr_in6(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::net6::udp_connect(id, ip, port)
        }
        SockKind::Tcp6(id) => {
            let (ip, port) = match read_sockaddr_in6(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::net6::tcp_connect(id, ip, port)
        }
        SockKind::Nl(id) => {
            let sa = match read_sockaddr_nl(addr, len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            crate::netlink::connect(id, &sa)
        }
    };
    match r {
        Ok(()) => 0,
        Err(e) => neg_err(e),
    }
}

fn sys_sendto(fd: u64, buf: u64, len: u64, _flags: u64, dest: u64, destlen: u64) -> u64 {
    let kind = match sock_kind(fd) {
        Ok(k) => k,
        Err(e) => return e,
    };
    if let SockKind::Nl(id) = kind {
        return nl_send(id, buf, len, dest, destlen);
    }
    if let SockKind::Tcp(id) = kind {
        if dest != 0 {
            return EISCONN;
        }
        return tcp_write(id, buf, len);
    }
    if let SockKind::Tcp6(id) = kind {
        if dest != 0 {
            return EISCONN;
        }
        return tcp6_write(id, buf, len);
    }
    let id = match kind {
        SockKind::Udp(id) => id,
        SockKind::Udp6(id) => id,
        SockKind::Tcp(_) | SockKind::Tcp6(_) | SockKind::Nl(_) => return ENOTSOCK,
    };
    let v6 = matches!(kind, SockKind::Udp6(_));
    if len as usize > MAX_IO {
        return EFAULT;
    }
    if (len as usize) > crate::net::DGRAM_MAX {
        return EMSGSIZE;
    }
    let bytes = if len == 0 {
        Vec::new()
    } else {
        let Some(b) = copy_from_user(buf, len as usize) else {
            return EFAULT;
        };
        b
    };
    let sent = if v6 {
        let dst = if dest == 0 {
            None
        } else {
            match read_sockaddr_in6(dest, destlen) {
                Ok(v) => Some(v),
                Err(e) => return e,
            }
        };
        crate::net6::udp_send(id, &bytes, dst)
    } else {
        let dst = if dest == 0 {
            None
        } else {
            match read_sockaddr_in(dest, destlen) {
                Ok(v) => Some(v),
                Err(e) => return e,
            }
        };
        crate::net::udp_send(id, &bytes, dst)
    };
    match sent {
        Ok(n) => n as u64,
        Err(e) => neg_err(e),
    }
}

fn sys_recvfrom(fd: u64, buf: u64, len: u64, _flags: u64, src: u64, srclen: u64) -> u64 {
    let kind = match sock_kind(fd) {
        Ok(k) => k,
        Err(e) => return e,
    };
    if let SockKind::Nl(id) = kind {
        return nl_recv(id, buf, len, src, srclen);
    }
    if let SockKind::Tcp(id) = kind {
        return tcp_read(id, buf, len, src, srclen);
    }
    if let SockKind::Tcp6(id) = kind {
        return tcp6_read(id, buf, len, src, srclen);
    }
    let (id, v6) = match kind {
        SockKind::Udp(id) => (id, false),
        SockKind::Udp6(id) => (id, true),
        SockKind::Tcp(_) | SockKind::Tcp6(_) | SockKind::Nl(_) => return ENOTSOCK,
    };
    if buf == 0 || len == 0 {
        return 0;
    }
    if len as usize > MAX_IO {
        return EFAULT;
    }
    let cap = (len as usize).min(crate::net::DGRAM_MAX);
    let mut tmp = alloc::vec![0u8; cap];
    let nonblock = if v6 {
        crate::net6::udp_nonblock(id)
    } else {
        crate::net::udp_nonblock(id)
    };
    loop {
        let got = if v6 {
            crate::net6::udp_recv(id, &mut tmp).map(|(n, addr, port)| (n, Err((addr, port))))
        } else {
            crate::net::udp_recv(id, &mut tmp).map(|(n, addr, port)| (n, Ok((addr, port))))
        };
        match got {
            Ok((n, peer)) => {
                if !u_write(buf, &tmp[..n]) {
                    return EFAULT;
                }
                let wrote = match peer {
                    Ok((addr, port)) => write_sockaddr_in(src, srclen, addr, port),
                    Err((addr, port)) => write_sockaddr_in6(src, srclen, addr, port),
                };
                if let Err(e) = wrote {
                    return e;
                }
                return n as u64;
            }
            Err(crate::net::EAGAIN) if !nonblock => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return EINTR;
                }
                x86_64::instructions::hlt();
            }
            Err(e) => return neg_err(e),
        }
    }
}

fn sys_getsockname(fd: u64, addr: u64, len: u64) -> u64 {
    let wrote = match sock_kind(fd) {
        Ok(SockKind::Udp(id)) => {
            let (ip, port) = crate::net::udp_name(id).unwrap_or((0, 0));
            write_sockaddr_in(addr, len, ip, port)
        }
        Ok(SockKind::Tcp(id)) => {
            let (ip, port) = crate::net::tcp_name(id).unwrap_or((0, 0));
            write_sockaddr_in(addr, len, ip, port)
        }
        Ok(SockKind::Udp6(id)) => {
            let (ip, port) = crate::net6::udp_name(id).unwrap_or((crate::net6::UNSPEC, 0));
            write_sockaddr_in6(addr, len, ip, port)
        }
        Ok(SockKind::Tcp6(id)) => {
            let (ip, port) = crate::net6::tcp_name(id).unwrap_or((crate::net6::UNSPEC, 0));
            write_sockaddr_in6(addr, len, ip, port)
        }
        Ok(SockKind::Nl(id)) => {
            let port = match crate::netlink::port_of(id) {
                Ok(p) => p,
                Err(e) => return neg_err(e),
            };
            write_sockaddr_nl(addr, len, port)
        }
        Err(e) => return e,
    };
    match wrote {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn sys_getpeername(fd: u64, addr: u64, len: u64) -> u64 {
    let wrote = match sock_kind(fd) {
        Ok(SockKind::Udp(id)) => match crate::net::udp_peer(id) {
            Some((ip, port)) => write_sockaddr_in(addr, len, ip, port),
            None => return ENOTCONN,
        },
        Ok(SockKind::Tcp(id)) => match crate::net::tcp_peer(id) {
            Some((ip, port)) => write_sockaddr_in(addr, len, ip, port),
            None => return ENOTCONN,
        },
        Ok(SockKind::Udp6(id)) => match crate::net6::udp_peer(id) {
            Some((ip, port)) => write_sockaddr_in6(addr, len, ip, port),
            None => return ENOTCONN,
        },
        Ok(SockKind::Tcp6(id)) => match crate::net6::tcp_peer(id) {
            Some((ip, port)) => write_sockaddr_in6(addr, len, ip, port),
            None => return ENOTCONN,
        },
        Ok(SockKind::Nl(id)) => match crate::netlink::peer(id) {
            Ok(Some(pid)) => write_sockaddr_nl(addr, len, pid),
            Ok(None) => return ENOTCONN,
            Err(e) => return neg_err(e),
        },
        Err(e) => return e,
    };
    match wrote {
        Ok(()) => 0,
        Err(e) => e,
    }
}

const EISCONN: u64 = (-(106i64)) as u64;
const ENOTCONN: u64 = (-(107i64)) as u64;

fn tcp_write(id: usize, buf: u64, len: u64) -> u64 {
    if len == 0 {
        return 0;
    }
    let Some(bytes) = copy_from_user(buf, len as usize) else {
        return EFAULT;
    };
    let nonblock = crate::net::tcp_nonblock(id);
    let mut off = 0usize;
    loop {
        match crate::net::tcp_send(id, &bytes[off..]) {
            Ok(0) => return off as u64,
            Ok(n) => {
                off += n;
                if off == bytes.len() {
                    return off as u64;
                }
            }
            Err(crate::net::EAGAIN) if !nonblock => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return if off > 0 { off as u64 } else { EINTR };
                }
                x86_64::instructions::hlt();
            }
            Err(e) => return if off > 0 { off as u64 } else { neg_err(e) },
        }
    }
}

fn tcp6_write(id: usize, buf: u64, len: u64) -> u64 {
    if len == 0 {
        return 0;
    }
    let Some(bytes) = copy_from_user(buf, len as usize) else {
        return EFAULT;
    };
    let nonblock = crate::net6::tcp_nonblock(id);
    let mut off = 0usize;
    loop {
        match crate::net6::tcp_send(id, &bytes[off..]) {
            Ok(0) => return off as u64,
            Ok(n) => {
                off += n;
                if off == bytes.len() {
                    return off as u64;
                }
            }
            Err(crate::net6::EAGAIN) if !nonblock => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return if off > 0 { off as u64 } else { EINTR };
                }
                x86_64::instructions::hlt();
            }
            Err(e) => return if off > 0 { off as u64 } else { neg_err(e) },
        }
    }
}

fn tcp_read(id: usize, buf: u64, len: u64, src: u64, srclen: u64) -> u64 {
    if buf == 0 || len == 0 {
        return 0;
    }
    if len as usize > MAX_IO {
        return EFAULT;
    }
    let mut tmp = alloc::vec![0u8; len as usize];
    let nonblock = crate::net::tcp_nonblock(id);
    loop {
        match crate::net::tcp_recv(id, &mut tmp) {
            Ok((n, addr, port)) => {
                if n > 0 && !u_write(buf, &tmp[..n]) {
                    return EFAULT;
                }
                if let Err(e) = write_sockaddr_in(src, srclen, addr, port) {
                    return e;
                }
                return n as u64;
            }
            Err(crate::net::EAGAIN) if !nonblock => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return EINTR;
                }
                // Блокирующий читатель сам качает кадры: проводные данные
                // приходят по прерыванию, ждать некому.
                crate::net::pump();
                x86_64::instructions::hlt();
            }
            Err(e) => return neg_err(e),
        }
    }
}

fn tcp6_read(id: usize, buf: u64, len: u64, src: u64, srclen: u64) -> u64 {
    if buf == 0 || len == 0 {
        return 0;
    }
    if len as usize > MAX_IO {
        return EFAULT;
    }
    let mut tmp = alloc::vec![0u8; len as usize];
    let nonblock = crate::net6::tcp_nonblock(id);
    loop {
        match crate::net6::tcp_recv(id, &mut tmp) {
            Ok((n, addr, port)) => {
                if n > 0 && !u_write(buf, &tmp[..n]) {
                    return EFAULT;
                }
                if let Err(e) = write_sockaddr_in6(src, srclen, addr, port) {
                    return e;
                }
                return n as u64;
            }
            Err(crate::net6::EAGAIN) if !nonblock => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return EINTR;
                }
                // Блокирующий читатель сам качает кадры, как у IPv4.
                crate::net::pump();
                x86_64::instructions::hlt();
            }
            Err(e) => return neg_err(e),
        }
    }
}

/// `SO_REUSEADDR` (2) и `SO_BROADCAST` (6) пишутся в сокет и читаются обратно.
fn sys_setsockopt(fd: u64, level: u64, opt: u64, val: u64, len: u64) -> u64 {
    let kind = match sock_kind(fd) {
        Ok(k) => k,
        Err(e) => return e,
    };
    if level == 1 && (opt == 2 || opt == 6) {
        if len < 4 || val == 0 {
            return EINVAL;
        }
        let mut raw = [0u8; 4];
        if !u_read(val, &mut raw) {
            return EFAULT;
        }
        let on = i32::from_le_bytes(raw) != 0;
        if let SockKind::Nl(_) = kind {
            return ENOPROTOOPT;
        }
        let rc = match kind {
            SockKind::Udp(id) => crate::net::udp_set_opt(id, opt as u32, on),
            SockKind::Tcp(id) => crate::net::tcp_set_opt(id, opt as u32, on),
            SockKind::Udp6(id) => crate::net6::udp_set_opt(id, opt as u32, on),
            SockKind::Tcp6(id) => crate::net6::tcp_set_opt(id, opt as u32, on),
            SockKind::Nl(_) => return ENOPROTOOPT,
        };
        return match rc {
            Ok(()) => 0,
            Err(e) => neg_err(e),
        };
    }
    // IPV6_V6ONLY. Стек и так только IPv6: 0 отвергается, остальное успех.
    if level == 41 && opt == 26 {
        match kind {
            SockKind::Udp6(_) | SockKind::Tcp6(_) => {}
            _ => return ENOPROTOOPT,
        }
        if len < 4 || val == 0 {
            return EINVAL;
        }
        let mut raw = [0u8; 4];
        if !u_read(val, &mut raw) {
            return EFAULT;
        }
        if i32::from_le_bytes(raw) == 0 {
            return EOPNOTSUPP;
        }
        return 0;
    }
    ENOPROTOOPT
}

fn sys_getsockopt(fd: u64, level: u64, opt: u64, val: u64, len_ptr: u64) -> u64 {
    let kind = match sock_kind(fd) {
        Ok(k) => k,
        Err(_) => return ENOTSOCK,
    };
    // SOL_SOCKET / SO_TYPE. TCP — 1, UDP — 2.
    if level == 1 && opt == 3 {
        let typ: i32 = match kind {
            SockKind::Tcp(_) | SockKind::Tcp6(_) => 1,
            SockKind::Udp(_) | SockKind::Udp6(_) => 2,
            SockKind::Nl(id) => match crate::netlink::sock_type(id) {
                Ok(t) => t,
                Err(e) => return neg_err(e),
            },
        };
        if !u_write(val, &typ.to_le_bytes()) {
            return EFAULT;
        }
        if len_ptr != 0 && !u_write(len_ptr, &4u32.to_le_bytes()) {
            return EFAULT;
        }
        return 0;
    }
    if level == 1 && (opt == 2 || opt == 6) {
        if let SockKind::Nl(_) = kind {
            return ENOPROTOOPT;
        }
        let rc = match kind {
            SockKind::Udp(id) => crate::net::udp_get_opt(id, opt as u32),
            SockKind::Tcp(id) => crate::net::tcp_get_opt(id, opt as u32),
            SockKind::Udp6(id) => crate::net6::udp_get_opt(id, opt as u32),
            SockKind::Tcp6(id) => crate::net6::tcp_get_opt(id, opt as u32),
            SockKind::Nl(_) => return ENOPROTOOPT,
        };
        let v = match rc {
            Ok(v) => v,
            Err(e) => return neg_err(e),
        };
        if !u_write(val, &v.to_le_bytes()) {
            return EFAULT;
        }
        if len_ptr != 0 && !u_write(len_ptr, &4u32.to_le_bytes()) {
            return EFAULT;
        }
        return 0;
    }
    if level == 41 && opt == 26 {
        match kind {
            SockKind::Udp6(_) | SockKind::Tcp6(_) => {}
            _ => return ENOPROTOOPT,
        }
        let v: i32 = 1;
        if !u_write(val, &v.to_le_bytes()) {
            return EFAULT;
        }
        if len_ptr != 0 && !u_write(len_ptr, &4u32.to_le_bytes()) {
            return EFAULT;
        }
        return 0;
    }
    ENOPROTOOPT
}

// ---- Файловые операции ----

fn sys_read(fd: u64, buf: u64, len: u64) -> u64 {
    if buf == 0 || len == 0 {
        return 0;
    }
    if len as usize > MAX_IO {
        return EFAULT;
    }
    // Определяем вид fd коротко под локом, читаем без удержания лока
    // (консоль/pipe блокируются — их ждущие циклы не должны держать таблицу).
    enum Kind {
        Console(bool),
        Pipe(usize),
        Udp,
        Tcp(usize),
        Udp6,
        Tcp6(usize),
        Nl,
        File(String, u64, Option<Vec<u8>>),
        Bad(u64),
    }
    let kind = with_current_fds(|fds| match fds.get_mut(fd as usize).and_then(|x| x.as_mut()) {
        Some(Fd::Console { writable: false, nonblock, .. }) => Kind::Console(*nonblock),
        Some(Fd::Udp { .. }) => Kind::Udp,
        Some(Fd::Tcp { id }) => Kind::Tcp(*id),
        Some(Fd::Udp6 { .. }) => Kind::Udp6,
        Some(Fd::Tcp6 { id }) => Kind::Tcp6(*id),
        Some(Fd::Nl { .. }) => Kind::Nl,
        Some(Fd::Pipe { id, writable: false }) => Kind::Pipe(*id),
        Some(Fd::File { name, offset, accmode, dirty, .. }) if *accmode != 1 => {
            Kind::File(name.clone(), *offset, dirty.clone())
        }
        Some(Fd::Dir { .. }) => Kind::Bad(EISDIR),
        Some(Fd::File { .. }) => Kind::Bad(EBADF),
        Some(Fd::Console { .. }) | Some(Fd::Pipe { .. }) | Some(Fd::Epoll { .. }) => {
            Kind::Bad(EBADF)
        }
        None => Kind::Bad(EBADF),
    });
    match kind {
        Err(e) => e,
        Ok(Kind::Udp) | Ok(Kind::Udp6) | Ok(Kind::Nl) => sys_recvfrom(fd, buf, len, 0, 0, 0),
        Ok(Kind::Tcp(id)) => tcp_read(id, buf, len, 0, 0),
        Ok(Kind::Tcp6(id)) => tcp6_read(id, buf, len, 0, 0),
        Ok(Kind::Console(nonblock)) => console_read(buf, len, nonblock),
        Ok(Kind::Pipe(id)) => {
            let mut tmp = alloc::vec![0u8; len as usize];
            let n = pipe_read(id, &mut tmp);
            if n as i64 >= 0 && n > 0 && !u_write(buf, &tmp[..n as usize]) {
                return EFAULT;
            }
            n
        }
        Ok(Kind::File(name, offset, dirty)) => {
            let mut written = 0u64;
            let mut pos = offset;
            while written < len {
                let chunk = ((len - written) as usize).min(256 * 1024);
                let mut tmp = alloc::vec![0u8; chunk];
                let n = if let Some(d) = &dirty {
                    if pos as usize >= d.len() {
                        0
                    } else {
                        let n = (d.len() - pos as usize).min(chunk);
                        tmp[..n].copy_from_slice(&d[pos as usize..pos as usize + n]);
                        n
                    }
                } else {
                    crate::fs::read_at(&name, pos, &mut tmp).max(0) as usize
                };
                if n == 0 {
                    break;
                }
                if !u_write(buf + written, &tmp[..n]) {
                    return if written == 0 { EFAULT } else { written };
                }
                pos += n as u64;
                written += n as u64;
                if (n as u64) < chunk as u64 {
                    break;
                }
            }
            // Продвигаем курсор.
            let _ = with_fd(fd, |f| {
                if let Fd::File { offset, .. } = f {
                    *offset = pos;
                }
            });
            written
        }
        Ok(Kind::Bad(e)) => e,
    }
}

/// Упрощённое чтение консоли: побайтово из очереди клавиатуры.
/// Сигнал это чтение не прерывает: здесь блокируется строка шелла.
fn console_read(buf: u64, len: u64, nonblock: bool) -> u64 {
    for i in 0..len {
        let b = if nonblock {
            match crate::input::with_input(|q| q.pop()) {
                Some(b) => b,
                None => return if i == 0 { EAGAIN } else { i },
            }
        } else {
            console_read_byte()
        };
        if !u_write(buf + i, &[b]) {
            return if i == 0 { EFAULT } else { i };
        }
    }
    len
}

fn sys_write(fd: u64, buf: u64, len: u64) -> u64 {
    if buf == 0 || len == 0 {
        return 0;
    }
    let Some(bytes) = copy_from_user(buf, len as usize) else {
        return EFAULT;
    };
    // Консоль/pipe пишем без удержания лока таблицы (pipe может блокировать).
    enum Kind {
        Console,
        Pipe(usize),
        Udp(usize),
        Tcp(usize),
        Udp6(usize),
        Tcp6(usize),
        Nl(usize),
        File,
        Bad,
    }
    let kind = with_current_fds(|fds| match fds.get_mut(fd as usize).and_then(|x| x.as_mut()) {
        Some(Fd::Console { writable: true, .. }) => Kind::Console,
        Some(Fd::Pipe { id, writable: true }) => Kind::Pipe(*id),
        Some(Fd::Udp { id }) => Kind::Udp(*id),
        Some(Fd::Tcp { id }) => Kind::Tcp(*id),
        Some(Fd::Udp6 { id }) => Kind::Udp6(*id),
        Some(Fd::Tcp6 { id }) => Kind::Tcp6(*id),
        Some(Fd::Nl { id }) => Kind::Nl(*id),
        Some(Fd::File { accmode, .. }) if *accmode != 0 => Kind::File,
        _ => Kind::Bad,
    });
    match kind {
        Ok(Kind::Console) => console_write(&bytes),
        Ok(Kind::Pipe(id)) => pipe_write(id, &bytes),
        Ok(Kind::Udp(id)) => match crate::net::udp_send(id, &bytes, None) {
            Ok(n) => n as u64,
            Err(e) => neg_err(e),
        },
        Ok(Kind::Udp6(id)) => match crate::net6::udp_send(id, &bytes, None) {
            Ok(n) => n as u64,
            Err(e) => neg_err(e),
        },
        Ok(Kind::Tcp(id)) => tcp_write(id, buf, len),
        Ok(Kind::Tcp6(id)) => tcp6_write(id, buf, len),
        Ok(Kind::Nl(id)) => match crate::netlink::send(id, &bytes, None) {
            Ok(n) => n as u64,
            Err(e) => neg_err(e),
        },
        Ok(Kind::File) => with_fd(fd, |f| write_file_bytes(f, &bytes)).unwrap_or(EBADF),
        _ => EBADF,
    }
}

/// Обычный файл, открытый на запись. Каталог, канал, сокет и `O_RDONLY` —
/// `EINVAL`, как у Linux: это не отсутствие номера.
fn ftruncate_target(f: &Fd) -> Result<String, u64> {
    match f {
        Fd::File { name, accmode, .. } if *accmode != 0 => Ok(name.clone()),
        _ => Err(EINVAL),
    }
}

fn sys_truncate(path_ptr: u64, len: u64) -> u64 {
    if (len as i64) < 0 {
        return EINVAL;
    }
    let Some(path) = task::copy_user_cstr(path_ptr, 256) else { return EFAULT };
    let canon = match walked(&path, true) {
        Ok(c) => c,
        Err(e) => return e,
    };
    commit_truncate(&canon, len)
}

fn sys_ftruncate(fd: u64, len: u64) -> u64 {
    if (len as i64) < 0 {
        return EINVAL;
    }
    match with_fd(fd, |f| ftruncate_target(f)) {
        Err(e) => e,
        Ok(Err(e)) => e,
        Ok(Ok(name)) => commit_truncate(&name, len),
    }
}

/// Сначала хранилище, потом грязные образы. Таблицы fd берутся до ext2:
/// запись файла уже держит fd и только потом хранилище.
fn commit_truncate(path: &str, len: u64) -> u64 {
    let mut tables = task::fd_tables();
    tables.sort_by_key(|t| Arc::as_ptr(t) as usize);
    tables.dedup_by(|a, b| Arc::ptr_eq(a, b));
    let mut guards = Vec::new();
    for t in &tables {
        guards.push(t.lock());
    }
    let r = crate::fs::truncate(path, len);
    if r.is_ok() {
        let n = len as usize;
        for g in guards.iter_mut() {
            resize_dirty_in(g, path, n);
        }
    }
    drop(guards);
    match r {
        Ok(()) => 0,
        Err(e) => fs_err(e),
    }
}

fn same_file(path: &str, name: &str) -> bool {
    if path == name {
        return true;
    }
    if crate::ext2::mounted() {
        return crate::ext2::ino_of(path).is_some_and(|ino| crate::ext2::ino_of(name) == Some(ino));
    }
    false
}

fn resize_dirty_in(fds: &mut Fds, path: &str, len: usize) {
    for slot in fds.iter_mut().flatten() {
        if let Fd::File {
            name,
            dirty: Some(data),
            ..
        } = slot
        {
            if same_file(path, name) {
                if data.len() > len {
                    data.truncate(len);
                } else if data.len() < len {
                    data.resize(len, 0);
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn test_fit_dirty(fds: &mut Fds, path: &str, len: usize) {
    resize_dirty_in(fds, path, len);
}

pub(crate) const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
pub(crate) const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;

fn falloc_mode_ok(mode: i32) -> bool {
    mode == 0
        || mode == FALLOC_FL_KEEP_SIZE
        || mode == (FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE)
}

/// Дополнить грязный образ нулями. Более длинный не ужимать: `close` пишет
/// его целиком и стёр бы хвост, который `fallocate` не трогал.
fn grow_dirty_in(fds: &mut Fds, path: &str, len: usize) {
    for slot in fds.iter_mut().flatten() {
        if let Fd::File {
            name,
            dirty: Some(data),
            ..
        } = slot
        {
            if same_file(path, name) && data.len() < len {
                data.resize(len, 0);
            }
        }
    }
}

fn punch_dirty_in(fds: &mut Fds, path: &str, start: u64, end: u64) {
    for slot in fds.iter_mut().flatten() {
        if let Fd::File {
            name,
            dirty: Some(data),
            ..
        } = slot
        {
            if !same_file(path, name) {
                continue;
            }
            let from = (start as usize).min(data.len());
            let to = (end as usize).min(data.len());
            if from < to {
                data[from..to].fill(0);
            }
        }
    }
}

/// `fallocate` по уже взятым таблицам. Смещение fd не двигается.
/// Плохой `offset`/`len` — `EINVAL` до поиска fd. Чужой режим — `EOPNOTSUPP`
/// после того, как номер нашёлся. Каталог — `EISDIR`, канал — `ESPIPE`,
/// сокет, консоль и epoll — `ENODEV`. Не файл для записи — `EBADF`.
pub(crate) fn fallocate_fds(
    tables: &mut [&mut Fds],
    which: usize,
    fd: u64,
    mode: i32,
    offset: i64,
    len: i64,
) -> u64 {
    if offset < 0 || len <= 0 {
        return EINVAL;
    }
    let name = {
        let Some(table) = tables.get(which) else {
            return EBADF;
        };
        let Some(slot) = table.get(fd as usize).and_then(|s| s.as_ref()) else {
            return EBADF;
        };
        if !falloc_mode_ok(mode) {
            return EOPNOTSUPP;
        }
        match slot {
            Fd::File { accmode: 0, .. } => return EBADF,
            Fd::File { name, .. } => name.clone(),
            Fd::Dir { .. } => return EISDIR,
            Fd::Pipe { .. } => return ESPIPE,
            _ => return ENODEV,
        }
    };
    let end = match offset.checked_add(len) {
        Some(n) if n >= 0 => n as u64,
        _ => return EFBIG,
    };
    if end > DIRTY_CAP as u64 {
        return EFBIG;
    }
    if let Some(span) = crate::ext2::max_file_len() {
        if end > span.min(crate::fs::TRUNC_CAP) {
            return EFBIG;
        }
    } else if end > crate::fs::TRUNC_CAP {
        return EFBIG;
    }
    let store = crate::fs::size_of(&name);
    if store < 0 {
        return ENOENT;
    }
    let store = store as u64;
    let mut logical = store;
    for table in tables.iter() {
        for slot in table.iter().flatten() {
            if let Fd::File {
                name: n,
                dirty: Some(data),
                ..
            } = slot
            {
                if same_file(&name, n) {
                    logical = logical.max(data.len() as u64);
                }
            }
        }
    }
    let start = offset as u64;
    if mode == FALLOC_FL_KEEP_SIZE && end > logical {
        return EOPNOTSUPP;
    }
    let punched = mode == (FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE);
    let r = if mode == 0 && end > logical {
        crate::fs::fallocate_grow(&name, start, end)
    } else if punched {
        if start >= store {
            Ok(())
        } else {
            crate::fs::fallocate_punch(&name, start, end.min(store))
        }
    } else if start >= store {
        Ok(())
    } else {
        crate::fs::fallocate_keep(&name, start, end.min(store))
    };
    if let Err(e) = r {
        return fs_err(e);
    }
    if mode == 0 && end > logical {
        let n = end as usize;
        for table in tables.iter_mut() {
            grow_dirty_in(table, &name, n);
        }
    } else if punched {
        for table in tables.iter_mut() {
            punch_dirty_in(table, &name, start, end);
        }
    }
    0
}

/// Таблицы fd берутся до хранилища, как у `truncate`. Пустой вызов без
/// задачи — `EPERM`. Отрицательное смещение и нулевая длина — `EINVAL` раньше.
fn sys_fallocate(fd: u64, mode: u64, offset: u64, len: u64) -> u64 {
    let offset = offset as i64;
    let len = len as i64;
    if offset < 0 || len <= 0 {
        return EINVAL;
    }
    let Some(mine) = task::with_current_task(|t| t.fds.clone()) else {
        return EPERM;
    };
    let mut tables = task::fd_tables();
    tables.sort_by_key(|t| Arc::as_ptr(t) as usize);
    tables.dedup_by(|a, b| Arc::ptr_eq(a, b));
    let Some(which) = tables.iter().position(|t| Arc::ptr_eq(t, &mine)) else {
        return EPERM;
    };
    let mut guards = Vec::new();
    for t in &tables {
        guards.push(t.lock());
    }
    let mut refs = Vec::new();
    for g in guards.iter_mut() {
        refs.push(&mut **g);
    }
    let mode = if mode > i32::MAX as u64 {
        -1
    } else {
        mode as i32
    };
    fallocate_fds(&mut refs, which, fd, mode, offset, len)
}

/// `fsync` и `fdatasync`. Отдельной метаданной нет, поэтому оба пишут
/// грязный образ целиком и не очищают буфер: следующий `close` пишет его
/// снова. Каталог и файл без буфера уже лежат в единственном хранилище.
/// Канал, сокет, консоль и epoll отвергаются.
fn sys_fsync(fd: u64) -> u64 {
    let snap = match with_fd(fd, |f| match f {
        Fd::File {
            name,
            dirty: Some(data),
            ..
        } => FsyncSnap::Write(name.clone(), data.clone()),
        Fd::File { .. } | Fd::Dir { .. } => FsyncSnap::Clean,
        _ => FsyncSnap::Invalid,
    }) {
        Ok(snap) => snap,
        Err(e) => return e,
    };
    match snap {
        FsyncSnap::Write(name, data) => fsync_of(&Fd::File {
            name,
            offset: 0,
            accmode: 1,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: Some(data),
            ofd: fresh_ofd(),
        }),
        FsyncSnap::Clean => 0,
        FsyncSnap::Invalid => EINVAL,
    }
}

enum FsyncSnap {
    Write(String, Vec<u8>),
    Clean,
    Invalid,
}

/// Та же проверка, что у `sys_fsync`, но без таблицы задачи.
fn fsync_of(f: &Fd) -> u64 {
    match f {
        Fd::File {
            name,
            dirty: Some(data),
            ..
        } => match crate::fs::write_canon(name, data) {
            Ok(_) => 0,
            Err(e) => fs_err(e),
        },
        Fd::File { .. } | Fd::Dir { .. } => 0,
        _ => EINVAL,
    }
}

fn sys_close(fd: u64) -> u64 {
    let taken = with_current_fds(|fds| {
        if fd as usize >= fds.len() {
            return None;
        }
        fds.set_cloexec(fd, false);
        let owner = fds.lock_owner();
        fds[fd as usize].take().map(|obj| (obj, owner))
    });
    match taken {
        Ok(Some((obj, owner))) => finish_close(obj, fd, owner),
        Ok(None) => EBADF,
        Err(e) => e,
    }
}

/// Закрыть описание, уже снятое с номера: сброс dirty, концы pipe, сокет, epoll.
/// `owner` — таблица, из которой номер снят. 0 — POSIX-замки не трогать.
fn finish_close(obj: Fd, fd: u64, owner: u64) -> u64 {
    if owner != 0 {
        posix_release_fd(owner, &obj);
    }
    let (ep_id, flushed) = match &obj {
        Fd::File { name, dirty: Some(data), .. } => {
            (None, crate::fs::write_canon(name, data).map(|_| ()))
        }
        Fd::Pipe { id, writable } => {
            pipe_close_end(*id, *writable);
            (None, Ok(()))
        }
        Fd::Udp { id } => {
            crate::net::udp_close(*id);
            (None, Ok(()))
        }
        Fd::Tcp { id } => {
            crate::net::tcp_close(*id);
            (None, Ok(()))
        }
        Fd::Udp6 { id } => {
            crate::net6::udp_close(*id);
            (None, Ok(()))
        }
        Fd::Tcp6 { id } => {
            crate::net6::tcp_close(*id);
            (None, Ok(()))
        }
        Fd::Nl { id } => {
            crate::netlink::close(*id);
            (None, Ok(()))
        }
        Fd::Epoll { id } => (Some(*id), Ok(())),
        _ => (None, Ok(())),
    };
    // Номер освобождён. Интересы, смотревшие на него, снимаем до повторной выдачи.
    epoll_on_close(ep_id, fd);
    match flushed {
        Ok(()) => 0,
        Err(e) => fs_err(e),
    }
}

/// `execve` закрывает номера с `FD_CLOEXEC`. Образ уже принят: неудачный
/// exec сюда не доходит и дескрипторы не трогает.
pub fn close_on_exec() {
    let bits = match with_current_fds(|fds| fds.cloexec_bits()) {
        Ok(b) => b,
        Err(_) => return,
    };
    for i in 0..64 {
        if bits & (1u64 << i) != 0 {
            let _ = sys_close(i as u64);
        }
    }
}

fn sys_chmod(path_ptr: u64, mode: u64) -> u64 {
    let Some(path) = task::copy_user_cstr(path_ptr, 256) else { return EFAULT };
    let canon = match walked(&path, true) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // Биты пишутся и читаются через stat. Проверки доступа по ним нет.
    match crate::fs::chmod(&canon, (mode as u32 & 0o7777) as u16) {
        Ok(()) => 0,
        Err(e) => fs_err(e),
    }
}

fn sys_fchmod(fd: u64, mode: u64) -> u64 {
    let path = with_fd(fd, |f| match f {
        Fd::File { name, .. } => Some(name.clone()),
        Fd::Dir { prefix, .. } => Some(prefix.clone()),
        _ => None,
    });
    match path {
        Ok(Some(p)) => match crate::fs::chmod(&p, (mode as u32 & 0o7777) as u16) {
            Ok(()) => 0,
            Err(e) => fs_err(e),
        },
        Ok(None) => EINVAL,
        Err(e) => e,
    }
}

fn sys_openat(dirfd: u64, path_ptr: u64, flags: u64, mode: u64) -> u64 {
    const O_ACCMODE: u64 = 3;
    const O_CREAT: u64 = 0x40;
    const O_TRUNC: u64 = 0x200;
    const O_APPEND: u64 = 0x400;
    const O_NONBLOCK: u64 = 0x800;
    const O_DIRECTORY: u64 = 0x10000;
    const O_NOFOLLOW: u64 = 0x20000;
    const O_CLOEXEC: u64 = 0x80000;
    /// x86_64: `__O_SYNC` | `O_DSYNC`. Любой из битов включает сброс.
    const O_SYNC: u64 = 0x101000;

    let Some(path) = task::copy_user_cstr(path_ptr, 256) else { return EFAULT };

    // Разрешение пути: относительный путь — от cwd, либо от dirfd-каталога.
    let canon = if path.starts_with('/') {
        match task_resolve(&path) {
            Some(c) => c,
            None => return ENAMETOOLONG,
        }
    } else if dirfd == AT_FDCWD || dirfd == u64::MAX {
        match task_resolve(&path) {
            Some(c) => c,
            None => return ENAMETOOLONG,
        }
    } else {
        // Относительно открытого каталога.
        let base = with_fd(dirfd, |f| match f {
            Fd::Dir { prefix, .. } => Some(prefix.clone()),
            _ => None,
        })
        .ok()
        .flatten();
        let Some(base) = base else { return ENOTDIR };
        let joined = if base == "/" {
            format!("/{}", path)
        } else {
            format!("{}/{}", base, path)
        };
        match task_resolve(&joined) {
            Some(c) => c,
            None => return ENAMETOOLONG,
        }
    };
    let follow_last = flags & O_NOFOLLOW == 0;
    let canon = match crate::fs::walk(&canon, follow_last) {
        Ok(p) => p,
        Err(e) => return fs_err(e),
    };
    if !follow_last && crate::fs::is_symlink(&canon) {
        return ELOOP;
    }

    let accmode = flags & O_ACCMODE;
    let cloexec = flags & O_CLOEXEC != 0;
    let want_dir = flags & O_DIRECTORY != 0;
    let is_dir = crate::fs::is_dir(&canon);
    let exists = crate::fs::exists(&canon);

    if is_dir {
        if want_dir || accmode == 0 {
            let mut slot = Some(Fd::Dir {
                prefix: canon,
                idx: 0,
                nonblock: flags & O_NONBLOCK != 0,
                ofd: fresh_ofd(),
            });
            return with_current_fds(|fds| alloc_fd(&mut slot, fds, cloexec)).unwrap_or(EMFILE);
        }
        return EISDIR;
    }
    if want_dir {
        return if exists { ENOTDIR } else { ENOENT };
    }
    if !exists {
        if flags & O_CREAT == 0 {
            return ENOENT;
        }
        if let Err(e) = crate::fs::parent_ok(&canon) {
            return fs_err(e);
        }
        let perm = ((mode as u32) & 0o777) & !task::current_umask();
        if let Err(e) = crate::fs::create_file(&canon, perm as u16) {
            return fs_err(e);
        }
    }
    // Существующий файл.
    if accmode == 0 && flags & O_TRUNC != 0 {
        // RDONLY+TRUNC — молча игнорируем TRUNC (POSIX такое не валиден).
    }
    let dirty = if accmode != 0 && flags & O_TRUNC != 0 {
        Some(Vec::new())
    } else {
        None
    };
    let mut slot = Some(Fd::File {
        name: canon,
        offset: 0,
        accmode: accmode as u8,
        append: flags & O_APPEND != 0,
        sync: flags & O_SYNC,
        nonblock: flags & O_NONBLOCK != 0,
        dirty,
        ofd: fresh_ofd(),
    });
    with_current_fds(|fds| alloc_fd(&mut slot, fds, cloexec)).unwrap_or(EMFILE)
}

fn sys_fstat(fd: u64, buf: u64) -> u64 {
    enum Hit {
        Ready(u64, u32, u64),
        File(String, Option<u64>),
        Dir(String),
    }
    let hit = with_fd(fd, |f| match f {
        Fd::Console { .. } => Hit::Ready(0, S_IFCHR | 0o620, 1),
        Fd::File { name, dirty, .. } => {
            Hit::File(name.clone(), dirty.as_ref().map(|d| d.len() as u64))
        }
        Fd::Dir { prefix, .. } => Hit::Dir(prefix.clone()),
        Fd::Pipe { .. } => Hit::Ready(0, S_IFCHR | 0o644, 1),
        Fd::Udp { .. } | Fd::Tcp { .. } | Fd::Udp6 { .. } | Fd::Tcp6 { .. } | Fd::Nl { .. } => {
            Hit::Ready(0, 0o140000 | 0o666, 1)
        }
        Fd::Epoll { .. } => Hit::Ready(0, S_IFREG | 0o600, 1),
    });
    let (uid, gid) = (task::cred_euid() as u32, task::cred_egid() as u32);
    let st = match hit {
        Ok(Hit::Ready(sz, mode, nlink)) => (sz, mode, nlink, uid, gid),
        Ok(Hit::File(name, dirty_len)) => {
            let size = dirty_len.unwrap_or_else(|| crate::fs::size_of(&name).max(0) as u64);
            let mode = crate::fs::mode_of(&name).unwrap_or(S_IFREG | 0o644);
            let (fuid, fgid) = crate::fs::owner_of(&name).unwrap_or((0, 0));
            (size, mode, 1, fuid, fgid)
        }
        Ok(Hit::Dir(name)) => {
            let mode = crate::fs::mode_of(&name).unwrap_or(S_IFDIR | 0o755);
            let (fuid, fgid) = crate::fs::owner_of(&name).unwrap_or((0, 0));
            (0, mode, crate::fs::nlink_of(&name).max(2), fuid, fgid)
        }
        Err(e) => return e,
    };
    if !write_stat(buf, st.0, st.1, st.2, st.3, st.4) {
        return EFAULT;
    }
    0
}

fn sys_newfstatat(dirfd: u64, path_ptr: u64, buf: u64, flags: u64) -> u64 {
    const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
    const AT_EMPTY_PATH: u64 = 0x1000;
    let empty = match task::copy_user_cstr(path_ptr, 256) {
        Some(p) => p.is_empty(),
        None => return EFAULT,
    };
    if empty && flags & AT_EMPTY_PATH != 0 {
        return sys_fstat(dirfd, buf);
    }
    let Some(path) = task::copy_user_cstr(path_ptr, 256) else { return EFAULT };
    let canon = if path.starts_with('/') || dirfd == AT_FDCWD || dirfd == u64::MAX {
        match task_resolve(&path) {
            Some(c) => c,
            None => return ENAMETOOLONG,
        }
    } else {
        let base = with_fd(dirfd, |f| match f {
            Fd::Dir { prefix, .. } => Some(prefix.clone()),
            _ => None,
        })
        .ok()
        .flatten();
        let Some(base) = base else { return ENOTDIR };
        let joined = if base == "/" {
            format!("/{}", path)
        } else {
            format!("{}/{}", base, path)
        };
        match task_resolve(&joined) {
            Some(c) => c,
            None => return ENAMETOOLONG,
        }
    };
    let canon = match crate::fs::walk(&canon, flags & AT_SYMLINK_NOFOLLOW == 0) {
        Ok(p) => p,
        Err(e) => return fs_err(e),
    };
    match stat_of(&canon) {
        Some((sz, mode, nlink, uid, gid)) => {
            if !write_stat(buf, sz, mode, nlink, uid, gid) {
                return EFAULT;
            }
            0
        }
        None => ENOENT,
    }
}

fn sys_statx(dirfd: u64, path_ptr: u64, flags: u64, _mask: u64, buf: u64) -> u64 {
    if buf == 0 {
        return EFAULT;
    }
    // struct statx (256 байт): заполняем базовые поля.
    let st = match task::copy_user_cstr(path_ptr, 256) {
        Some(path) if !path.is_empty() => {
            let canon = if path.starts_with('/') || dirfd == AT_FDCWD || dirfd == u64::MAX {
                match task_resolve(&path) {
                    Some(c) => c,
                    None => return ENAMETOOLONG,
                }
            } else {
                match task_resolve(&path) {
                    Some(c) => c,
                    None => return ENAMETOOLONG,
                }
            };
            const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
            let canon = match crate::fs::walk(&canon, flags & AT_SYMLINK_NOFOLLOW == 0) {
                Ok(p) => p,
                Err(e) => return fs_err(e),
            };
            stat_of(&canon)
        }
        Some(_) => {
            // AT_EMPTY_PATH: fstat по dirfd
            return sys_fstat(dirfd, buf);
        }
        None => return EFAULT,
    };
    let mut raw = [0u8; 256];
    match st {
        Some((sz, mode, nlink, uid, gid)) => {
            let now = crate::interrupts::uptime_ms();
            raw[0..4].copy_from_slice(&0x7ffu32.to_le_bytes());
            raw[4..8].copy_from_slice(&4096u32.to_le_bytes());
            raw[16..20].copy_from_slice(&(nlink as u32).to_le_bytes());
            raw[20..24].copy_from_slice(&uid.to_le_bytes());
            raw[24..28].copy_from_slice(&gid.to_le_bytes());
            raw[28..30].copy_from_slice(&(mode as u16).to_le_bytes());
            raw[32..40].copy_from_slice(&fake_ino("statx").to_le_bytes());
            raw[40..48].copy_from_slice(&sz.to_le_bytes());
            raw[48..56].copy_from_slice(&((sz + 511) / 512).to_le_bytes());
            for off in [64, 96, 112] {
                raw[off..off + 8].copy_from_slice(&(now / 1000).to_le_bytes());
                raw[off + 8..off + 16].copy_from_slice(&(((now % 1000) * 1_000_000).to_le_bytes()));
            }
            if !u_write(buf, &raw) {
                return EFAULT;
            }
            0
        }
        None => ENOENT,
    }
}

fn sys_lseek(fd: u64, offset: i64, whence: u64) -> u64 {
    use x86_64::structures::paging::Translate;
    let r = with_fd(fd, |f| match f {
        Fd::File { name, offset: cur, dirty, .. } => {
            let size = match dirty {
                Some(d) => d.len() as i64,
                None => crate::fs::size_of(name).max(0) as i64,
            };
            let base = match whence {
                0 => 0,               // SEEK_SET
                1 => *cur as i64,     // SEEK_CUR
                2 => size,            // SEEK_END
                _ => return EINVAL,
            };
            let Some(new) = base.checked_add(offset) else {
                return EINVAL;
            };
            if new < 0 {
                return EINVAL;
            }
            *cur = new as u64;
            new as u64
        }
        Fd::Dir { .. } => {
            // SEEK_SET на индекс записи: разрешаем позиционирование каталога.
            match whence {
                0 => {
                    if offset < 0 {
                        return EINVAL;
                    }
                    if let Fd::Dir { idx, .. } = f {
                        *idx = offset as usize;
                    }
                    offset as u64
                }
                _ => ESPIPE,
            }
        }
        _ => ESPIPE,
    });
    match r {
        Ok(code) => code,
        Err(e) => e,
    }
}

fn sys_pread(fd: u64, buf: u64, len: u64, pos: u64) -> u64 {
    // x86_64: pread64(fd, buf, count, pos) — pos целиком в arg4 (r10).
    sys_pread_full(fd, buf, len, pos)
}

fn sys_pread_full(fd: u64, buf: u64, len: u64, pos: u64) -> u64 {
    if buf == 0 || len == 0 {
        return 0;
    }
    if len as usize > MAX_IO {
        return EFAULT;
    }
    let r = with_fd(fd, |f| match f {
        Fd::File { name, dirty, .. } => {
            let data = dirty.clone();
            let name = name.clone();
            let n = if let Some(d) = data {
                if pos as usize >= d.len() {
                    0
                } else {
                    let n = (d.len() - pos as usize).min(len as usize);
                    if n > 0 && !u_write(buf, &d[pos as usize..pos as usize + n]) {
                        return EFAULT;
                    }
                    n
                }
            } else {
                let mut tmp = alloc::vec![0u8; len as usize];
                let n = crate::fs::read_at(&name, pos, &mut tmp).max(0) as usize;
                if n > 0 && !u_write(buf, &tmp[..n]) {
                    return EFAULT;
                }
                n
            };
            n as u64
        }
        _ => EBADF,
    });
    match r {
        Ok(v) => v,
        Err(e) => e,
    }
}

fn sys_pwrite(fd: u64, buf: u64, len: u64, pos: u64) -> u64 {
    if buf == 0 || len == 0 {
        return 0;
    }
    if len as usize > MAX_IO {
        return EFAULT;
    }
    let Some(bytes) = copy_from_user(buf, len as usize) else {
        return EFAULT;
    };
    let Some(end) = (pos as usize).checked_add(bytes.len()) else {
        return EINVAL;
    };
    if end > DIRTY_CAP {
        return EFBIG;
    }
    let r = with_fd(fd, |f| pwrite_file_bytes(f, &bytes, pos));
    match r {
        Ok(v) => v,
        Err(e) => e,
    }
}

/// Образ файла для отложенной записи. Больше 1 МиБ не держим: иначе close
/// не сотрёт хвост молча, а вернёт ошибку ещё до изменения.
const DIRTY_CAP: usize = 1024 * 1024;

/// `O_SYNC` / `O_DSYNC`: после успешной записи байтов пишем весь грязный
/// образ и оставляем его в fd. Таблица fd уже взята, поэтому это не
/// `sys_fsync`: тот взял бы её снова.
fn flush_if_sync(slot: &Fd) -> Result<(), u64> {
    match slot {
        Fd::File {
            sync,
            name,
            dirty: Some(data),
            ..
        } if *sync != 0 => match crate::fs::write_canon(name, data) {
            Ok(_) => Ok(()),
            Err(e) => Err(fs_err(e)),
        },
        _ => Ok(()),
    }
}

/// Запись байтов в обычный файл. Пустой срез — 0, без чтения и без сброса.
/// `EFBIG` и отказ чтения образ не меняют. После успешной правки `sync`
/// пишет образ; ошибка сброса заменяет длину, смещение уже сдвинуто.
fn write_file_bytes(slot: &mut Fd, bytes: &[u8]) -> u64 {
    if bytes.is_empty() {
        return 0;
    }
    let n = match slot {
        Fd::File {
            name,
            offset,
            accmode,
            append,
            dirty,
            ..
        } if *accmode != 0 => {
            if let Err(e) = seed_dirty(name, dirty) {
                return e;
            }
            let data = dirty.as_mut().unwrap();
            if *append {
                let end = data.len().saturating_add(bytes.len());
                if end > DIRTY_CAP {
                    return EFBIG;
                }
                data.extend_from_slice(bytes);
            } else {
                let pos = *offset as usize;
                let end = pos.saturating_add(bytes.len());
                if end > DIRTY_CAP {
                    return EFBIG;
                }
                if data.len() < end {
                    data.resize(end, 0);
                }
                data[pos..end].copy_from_slice(bytes);
                *offset += bytes.len() as u64;
            }
            bytes.len() as u64
        }
        _ => return EBADF,
    };
    match flush_if_sync(slot) {
        Ok(()) => n,
        Err(e) => e,
    }
}

/// `pwrite`: позиция аргумента, смещение fd не двигается. Пустой срез — 0.
/// Канал и прочее — `ESPIPE`. Сброс `sync` тот же, что у `write`.
fn pwrite_file_bytes(slot: &mut Fd, bytes: &[u8], pos: u64) -> u64 {
    if bytes.is_empty() {
        return 0;
    }
    let Some(end) = (pos as usize).checked_add(bytes.len()) else {
        return EINVAL;
    };
    if end > DIRTY_CAP {
        return EFBIG;
    }
    let n = match slot {
        Fd::File {
            name, accmode, dirty, ..
        } if *accmode != 0 => {
            if let Err(e) = seed_dirty(name, dirty) {
                return e;
            }
            let data = dirty.as_mut().unwrap();
            if data.len() < end {
                data.resize(end, 0);
            }
            data[pos as usize..end].copy_from_slice(bytes);
            bytes.len() as u64
        }
        _ => return ESPIPE,
    };
    match flush_if_sync(slot) {
        Ok(()) => n,
        Err(e) => e,
    }
}

fn seed_dirty(name: &str, dirty: &mut Option<Vec<u8>>) -> Result<(), u64> {
    if dirty.is_some() {
        return Ok(());
    }
    let seeded = match crate::fs::read_canon(name) {
        Some(v) if v.len() > DIRTY_CAP => return Err(EFBIG),
        Some(v) => v,
        None => Vec::new(),
    };
    *dirty = Some(seeded);
    Ok(())
}

/// Откуда `sendfile` читает. Обычный файл умеет и смещение, и `pread`.
/// Каталог ищется, но байтов файла у него нет. Канал, сокет и консоль
/// читаются потоком: указатель смещения для них — `ESPIPE`.
enum SendIn {
    File { name: String, pos: u64 },
    Dir,
    Stream,
}

enum SendOut {
    File { append: bool },
    Pipe(usize),
    Console,
    Udp(usize),
    Udp6(usize),
    Tcp(usize),
    Tcp6(usize),
    Nl(usize),
}

enum SendIo {
    Pipe(usize),
    Console,
    Udp(usize),
    Udp6(usize),
    Tcp(usize),
    Tcp6(usize),
    Nl(usize),
}

struct SendDefer {
    bytes: Vec<u8>,
    kind: SendIo,
    in_which: usize,
    in_fd: u64,
    name: String,
    in_pos: u64,
}

enum SendPlan {
    /// Копия уже легла в файл, либо копировать нечего. `off_after` —
    /// новое явное смещение, если указатель был.
    Done { n: u64, off_after: Option<i64> },
    /// Байты прочитаны, приёмник может ждать. Смещение входа ещё не сдвинуто.
    Defer(SendDefer),
}

fn classify_send_in(slot: &Fd) -> Result<SendIn, u64> {
    match slot {
        Fd::File { accmode: 1, .. } => Err(EBADF),
        Fd::File { name, offset, .. } => Ok(SendIn::File {
            name: name.clone(),
            pos: *offset,
        }),
        Fd::Dir { .. } => Ok(SendIn::Dir),
        Fd::Pipe { writable: false, .. } | Fd::Console { writable: false, .. } => Ok(SendIn::Stream),
        Fd::Udp { .. } | Fd::Tcp { .. } | Fd::Udp6 { .. } | Fd::Tcp6 { .. } | Fd::Nl { .. } => {
            Ok(SendIn::Stream)
        }
        _ => Err(EBADF),
    }
}

fn classify_send_out(slot: &Fd) -> Result<SendOut, u64> {
    match slot {
        Fd::File { accmode: 0, .. } => Err(EBADF),
        Fd::File { append, .. } => Ok(SendOut::File { append: *append }),
        Fd::Pipe { id, writable: true } => Ok(SendOut::Pipe(*id)),
        Fd::Console { writable: true, .. } => Ok(SendOut::Console),
        Fd::Udp { id } => Ok(SendOut::Udp(*id)),
        Fd::Udp6 { id } => Ok(SendOut::Udp6(*id)),
        Fd::Tcp { id } => Ok(SendOut::Tcp(*id)),
        Fd::Tcp6 { id } => Ok(SendOut::Tcp6(*id)),
        Fd::Nl { id } => Ok(SendOut::Nl(*id)),
        _ => Err(EBADF),
    }
}

fn send_range_ok(pos: i64, count: u64) -> Result<(), u64> {
    if pos < 0 || count > i64::MAX as u64 {
        return Err(EINVAL);
    }
    if pos.checked_add(count as i64).is_none() {
        return Err(EINVAL);
    }
    Ok(())
}

/// Кусок файла: грязный образ, если он есть, иначе хранилище. Дыра читается
/// нулями. Больше 1 МиБ за один вызов не забираем — хвост дочитает следующий.
fn send_file_slice(name: &str, dirty: &Option<Vec<u8>>, pos: u64, count: u64) -> Vec<u8> {
    let want = count.min(DIRTY_CAP as u64) as usize;
    if want == 0 {
        return Vec::new();
    }
    if let Some(data) = dirty {
        if pos as usize >= data.len() {
            return Vec::new();
        }
        let n = (data.len() - pos as usize).min(want);
        return data[pos as usize..pos as usize + n].to_vec();
    }
    let size = crate::fs::size_of(name);
    if size <= 0 || pos >= size as u64 {
        return Vec::new();
    }
    let n = ((size as u64 - pos) as usize).min(want);
    let mut buf = alloc::vec![0u8; n];
    let got = crate::fs::read_at(name, pos, &mut buf);
    if got <= 0 {
        return Vec::new();
    }
    buf.truncate(got as usize);
    buf
}

fn read_send_slice(tables: &[&mut Fds], which: usize, fd: u64, pos: u64, count: u64) -> Vec<u8> {
    match tables
        .get(which)
        .and_then(|t| t.get(fd as usize))
        .and_then(|s| s.as_ref())
    {
        Some(Fd::File { name, dirty, .. }) => send_file_slice(name, dirty, pos, count),
        _ => Vec::new(),
    }
}

/// Запись в грязный образ, как `write`, но без `O_APPEND`: его `sendfile`
/// отвергает раньше. Позиция за 1 МиБ — `EFBIG`, файл не меняется.
/// Ненулевой `sync` затем пишет образ; ошибка сброса — `Err`, смещение уже
/// сдвинуто.
fn write_send_file(slot: &mut Fd, bytes: &[u8]) -> Result<usize, u64> {
    let (name, pos) = match slot {
        Fd::File {
            name,
            offset,
            accmode,
            ..
        } if *accmode != 0 => (name.clone(), *offset as usize),
        _ => return Err(EBADF),
    };
    if pos >= DIRTY_CAP {
        return Err(EFBIG);
    }
    let n = {
        let Fd::File { dirty, offset, .. } = slot else {
            return Err(EBADF);
        };
        if let Err(e) = seed_dirty(&name, dirty) {
            return Err(e);
        }
        let data = dirty.as_mut().unwrap();
        let n = bytes.len().min(DIRTY_CAP - pos);
        if n == 0 {
            return Err(EFBIG);
        }
        let end = pos + n;
        if data.len() < end {
            data.resize(end, 0);
        }
        data[pos..end].copy_from_slice(&bytes[..n]);
        *offset += n as u64;
        n
    };
    flush_if_sync(slot)?;
    Ok(n)
}

fn bump_send_offset(fds: &mut Fds, fd: u64, name: &str, in_pos: u64, n: usize) {
    if n == 0 {
        return;
    }
    if let Some(Fd::File {
        name: cur, offset, ..
    }) = fds.get_mut(fd as usize).and_then(|s| s.as_mut())
    {
        if cur == name && *offset == in_pos {
            *offset += n as u64;
        }
    }
}

fn send_tcp_slice(id: usize, bytes: &[u8], v6: bool) -> u64 {
    if bytes.is_empty() {
        return 0;
    }
    let nonblock = if v6 {
        crate::net6::tcp_nonblock(id)
    } else {
        crate::net::tcp_nonblock(id)
    };
    let again = if v6 {
        crate::net6::EAGAIN
    } else {
        crate::net::EAGAIN
    };
    let mut off = 0usize;
    loop {
        let r = if v6 {
            crate::net6::tcp_send(id, &bytes[off..])
        } else {
            crate::net::tcp_send(id, &bytes[off..])
        };
        match r {
            Ok(0) => return off as u64,
            Ok(n) => {
                off += n;
                if off == bytes.len() {
                    return off as u64;
                }
            }
            Err(e) if e == again && !nonblock => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return if off > 0 { off as u64 } else { EINTR };
                }
                x86_64::instructions::hlt();
            }
            Err(e) => return if off > 0 { off as u64 } else { neg_err(e) },
        }
    }
}

fn perform_send(kind: &SendIo, bytes: &[u8]) -> u64 {
    match kind {
        SendIo::Pipe(id) => pipe_write(*id, bytes),
        SendIo::Console => console_write(bytes),
        SendIo::Udp(id) => match crate::net::udp_send(*id, bytes, None) {
            Ok(n) => n as u64,
            Err(e) => neg_err(e),
        },
        SendIo::Udp6(id) => match crate::net6::udp_send(*id, bytes, None) {
            Ok(n) => n as u64,
            Err(e) => neg_err(e),
        },
        SendIo::Tcp(id) => send_tcp_slice(*id, bytes, false),
        SendIo::Tcp6(id) => send_tcp_slice(*id, bytes, true),
        SendIo::Nl(id) => match crate::netlink::send(*id, bytes, None) {
            Ok(n) => n as u64,
            Err(e) => neg_err(e),
        },
    }
}

fn slot_of<'a>(tables: &'a [&mut Fds], which: usize, fd: u64) -> Result<&'a Fd, u64> {
    tables
        .get(which)
        .and_then(|t| t.get(fd as usize))
        .and_then(|s| s.as_ref())
        .ok_or(EBADF)
}

/// Разобрать вызов. Файл-приёмник заполняется здесь. Канал и сокет
/// возвращаются наружу: их запись может ждать, а таблицу fd держать нельзя.
fn sendfile_plan(
    tables: &mut [&mut Fds],
    out_which: usize,
    out_fd: u64,
    in_which: usize,
    in_fd: u64,
    start: Option<i64>,
    count: u64,
) -> Result<SendPlan, u64> {
    let in_kind = classify_send_in(slot_of(tables, in_which, in_fd)?)?;
    let pread = matches!(in_kind, SendIn::File { .. });
    let seek = matches!(in_kind, SendIn::File { .. } | SendIn::Dir);
    if start.is_some() && !pread {
        return Err(ESPIPE);
    }
    if start.is_some_and(|p| p < 0) {
        return Err(EINVAL);
    }
    let pos = match &in_kind {
        SendIn::File { pos, .. } => match start {
            Some(p) => p,
            None if *pos > i64::MAX as u64 => return Err(EINVAL),
            None => *pos as i64,
        },
        SendIn::Dir | SendIn::Stream => 0,
    };
    send_range_ok(pos, count)?;
    let out_kind = classify_send_out(slot_of(tables, out_which, out_fd)?)?;
    if matches!(out_kind, SendOut::File { append: true }) {
        return Err(EINVAL);
    }
    if count == 0 {
        if matches!(out_kind, SendOut::File { .. }) && !seek {
            return Err(EINVAL);
        }
        return Ok(SendPlan::Done {
            n: 0,
            off_after: start,
        });
    }
    let SendIn::File { name, pos: in_pos } = in_kind else {
        return Err(EINVAL);
    };
    let read_at = match start {
        Some(p) => p as u64,
        None => in_pos,
    };
    let bytes = read_send_slice(tables, in_which, in_fd, read_at, count);
    if bytes.is_empty() {
        return Ok(SendPlan::Done {
            n: 0,
            off_after: start,
        });
    }
    let same = in_which == out_which && in_fd == out_fd;
    match out_kind {
        SendOut::File { .. } => {
            let n = {
                let Some(slot) = tables
                    .get_mut(out_which)
                    .and_then(|t| t.get_mut(out_fd as usize))
                    .and_then(|s| s.as_mut())
                else {
                    return Err(EBADF);
                };
                write_send_file(slot, &bytes)?
            };
            if !same && start.is_none() {
                if let Some(table) = tables.get_mut(in_which) {
                    bump_send_offset(table, in_fd, &name, read_at, n);
                }
            }
            Ok(SendPlan::Done {
                n: n as u64,
                off_after: start.map(|p| p + n as i64),
            })
        }
        SendOut::Pipe(id) => Ok(plan_defer(bytes, SendIo::Pipe(id), in_which, in_fd, name, read_at)),
        SendOut::Console => Ok(plan_defer(bytes, SendIo::Console, in_which, in_fd, name, read_at)),
        SendOut::Udp(id) => Ok(plan_defer(bytes, SendIo::Udp(id), in_which, in_fd, name, read_at)),
        SendOut::Udp6(id) => Ok(plan_defer(bytes, SendIo::Udp6(id), in_which, in_fd, name, read_at)),
        SendOut::Tcp(id) => Ok(plan_defer(bytes, SendIo::Tcp(id), in_which, in_fd, name, read_at)),
        SendOut::Tcp6(id) => Ok(plan_defer(bytes, SendIo::Tcp6(id), in_which, in_fd, name, read_at)),
        SendOut::Nl(id) => Ok(plan_defer(bytes, SendIo::Nl(id), in_which, in_fd, name, read_at)),
    }
}

fn plan_defer(
    bytes: Vec<u8>,
    kind: SendIo,
    in_which: usize,
    in_fd: u64,
    name: String,
    in_pos: u64,
) -> SendPlan {
    SendPlan::Defer(SendDefer {
        bytes,
        kind,
        in_which,
        in_fd,
        name,
        in_pos,
    })
}

fn finish_send_defer(tables: &mut [&mut Fds], job: SendDefer, explicit: bool) -> (u64, Option<i64>) {
    let n = perform_send(&job.kind, &job.bytes);
    if (n as i64) < 0 {
        return (n, None);
    }
    if !explicit && n > 0 {
        if let Some(table) = tables.get_mut(job.in_which) {
            bump_send_offset(table, job.in_fd, &job.name, job.in_pos, n as usize);
        }
    }
    let off = if explicit && n > 0 {
        Some(job.in_pos as i64 + n as i64)
    } else if explicit {
        Some(job.in_pos as i64)
    } else {
        None
    };
    (n, off)
}

/// `sendfile` по уже взятым таблицам. `in_off` — явное смещение: позиция
/// fd входа не двигается, сюда пишется место после последнего прочитанного
/// байта. Замки `flock` и `fcntl` не смотрятся. Системный вызов сам берёт
/// лок таблицы и не держит его, пока канал или сокет ждёт.
#[cfg(test)]
pub(crate) fn sendfile_fds(
    tables: &mut [&mut Fds],
    out_which: usize,
    out_fd: u64,
    in_which: usize,
    in_fd: u64,
    mut in_off: Option<&mut i64>,
    count: u64,
) -> u64 {
    let start = in_off.as_deref().copied();
    match sendfile_plan(tables, out_which, out_fd, in_which, in_fd, start, count) {
        Err(e) => e,
        Ok(SendPlan::Done { n, off_after }) => {
            if let (Some(slot), Some(pos)) = (in_off.as_mut(), off_after) {
                **slot = pos;
            }
            n
        }
        Ok(SendPlan::Defer(job)) => {
            let (n, off) = finish_send_defer(tables, job, start.is_some());
            if (n as i64) >= 0 {
                if let (Some(slot), Some(pos)) = (in_off.as_mut(), off) {
                    **slot = pos;
                }
            }
            n
        }
    }
}

/// Системный вызов 40. Без задачи — `EPERM`. Чужой указатель смещения —
/// `EFAULT` раньше. Канал и сокет пишутся без лока таблицы: они могут ждать.
fn sys_sendfile(out_fd: u64, in_fd: u64, off_ptr: u64, count: u64) -> u64 {
    let mut user_off = None;
    if off_ptr != 0 {
        let mut raw = [0u8; 8];
        if !u_read(off_ptr, &mut raw) {
            return EFAULT;
        }
        user_off = Some(i64::from_le_bytes(raw));
    }
    let Some(mine) = task::with_current_task(|t| t.fds.clone()) else {
        return EPERM;
    };
    let planned = {
        let mut guard = mine.lock();
        sendfile_plan(&mut [&mut guard], 0, out_fd, 0, in_fd, user_off, count)
    };
    let (n, off_after) = match planned {
        Err(e) => return e,
        Ok(SendPlan::Done { n, off_after }) => (n, off_after),
        Ok(SendPlan::Defer(job)) => {
            let explicit = user_off.is_some();
            let in_fd = job.in_fd;
            let name = job.name.clone();
            let in_pos = job.in_pos;
            // Таблицы нет: запись сокета не должна держать лок fd.
            let (n, off) = {
                let mut held: [&mut Fds; 0] = [];
                finish_send_defer(&mut held, job, explicit)
            };
            if (n as i64) >= 0 && !explicit && n > 0 {
                let mut guard = mine.lock();
                bump_send_offset(&mut guard, in_fd, &name, in_pos, n as usize);
            }
            (n, off)
        }
    };
    if (n as i64) >= 0 {
        if let Some(pos) = off_after {
            if off_ptr != 0 && !u_write(off_ptr, &pos.to_le_bytes()) {
                return EFAULT;
            }
        }
    }
    n
}

const SPLICE_F_MOVE: u64 = 1;
const SPLICE_F_NONBLOCK: u64 = 2;
const SPLICE_F_MORE: u64 = 4;
const SPLICE_F_GIFT: u64 = 8;
const SPLICE_F_ALL: u64 = SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT;

struct SpliceOut {
    n: u64,
    /// Новое явное смещение входа. `None` — указателя не было.
    in_off: Option<i64>,
    out_off: Option<i64>,
}

struct SpliceReq {
    in_fd: u64,
    off_in: Option<i64>,
    out_fd: u64,
    off_out: Option<i64>,
    len: u64,
    flags: u64,
}

enum SpliceAct {
    Done(SpliceOut),
    /// В канале-приёмнике нет места, ждать можно.
    WaitRoom(usize),
    /// В канале-источнике пусто, писатели живы, ждать можно.
    WaitData(usize),
    WritePipe {
        bytes: Vec<u8>,
        pipe: usize,
        force_nb: bool,
        in_fd: u64,
        name: String,
        pos: u64,
        explicit: Option<i64>,
    },
    ReadPipe {
        pipe: usize,
        force_nb: bool,
        out_fd: u64,
        at: u64,
        move_off: bool,
        max_n: usize,
        explicit: Option<i64>,
    },
    CopyPipes {
        from: usize,
        to: usize,
        max_n: usize,
    },
}

fn splice_flag_nb(flags: u64) -> bool {
    flags & SPLICE_F_NONBLOCK != 0
}

fn splice_cap(len: u64, cap: usize) -> usize {
    if cap == 0 || len > cap as u64 {
        cap
    } else {
        len as usize
    }
}

fn pipe_in_info(id: usize) -> Result<(usize, usize, bool), u64> {
    let pipes = PIPES.lock();
    match pipes.get(id).and_then(|p| p.as_ref()) {
        Some(p) => Ok((p.len, p.writers, p.read_nb)),
        None => Err(EPIPE),
    }
}

fn pipe_out_info(id: usize) -> Result<(usize, usize, bool), u64> {
    let pipes = PIPES.lock();
    match pipes.get(id).and_then(|p| p.as_ref()) {
        Some(p) => Ok((PIPE_CAP - p.len, p.readers, p.write_nb)),
        None => Err(EPIPE),
    }
}

fn await_pipe_room(id: usize) -> Result<(), u64> {
    loop {
        let (space, readers, nb) = pipe_out_info(id)?;
        if readers == 0 {
            return Err(EPIPE);
        }
        if space > 0 {
            return Ok(());
        }
        if nb {
            return Err(EAGAIN);
        }
        if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
            return Err(EINTR);
        }
        x86_64::instructions::hlt();
    }
}

fn await_pipe_data(id: usize) -> Result<(), u64> {
    loop {
        let (len, writers, nb) = pipe_in_info(id)?;
        if len > 0 || writers == 0 {
            return Ok(());
        }
        if nb {
            return Err(EAGAIN);
        }
        if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
            return Err(EINTR);
        }
        x86_64::instructions::hlt();
    }
}

fn pipe_pull(id: usize, max_n: usize, force_nb: bool) -> Result<Vec<u8>, u64> {
    if max_n == 0 {
        return Ok(Vec::new());
    }
    let mut buf = alloc::vec![0u8; max_n];
    let n = pipe_read_flags(id, &mut buf, force_nb);
    if (n as i64) < 0 {
        return Err(n);
    }
    buf.truncate(n as usize);
    Ok(buf)
}

/// Запись в файл по явной позиции. `move_off` сдвигает смещение fd, только
/// если оно всё ещё равно `at`. Позиция за 1 МиБ — `EFBIG`, образ не заполняется.
/// Ненулевой `sync` затем пишет образ. Ошибка сброса не откатывает байты.
fn write_file_at(slot: &mut Fd, at: u64, bytes: &[u8], move_off: bool) -> Result<usize, u64> {
    let name = match slot {
        Fd::File { name, accmode, .. } if *accmode != 0 => name.clone(),
        _ => return Err(EBADF),
    };
    if at >= DIRTY_CAP as u64 {
        return Err(EFBIG);
    }
    let n = {
        let Fd::File { dirty, offset, .. } = slot else {
            return Err(EBADF);
        };
        if let Err(e) = seed_dirty(&name, dirty) {
            return Err(e);
        }
        let data = dirty.as_mut().unwrap();
        let pos = at as usize;
        let n = bytes.len().min(DIRTY_CAP - pos);
        if n == 0 {
            return Err(EFBIG);
        }
        let end = pos + n;
        if data.len() < end {
            data.resize(end, 0);
        }
        data[pos..end].copy_from_slice(&bytes[..n]);
        if move_off && *offset == at {
            *offset += n as u64;
        }
        n
    };
    flush_if_sync(slot)?;
    Ok(n)
}

fn splice_end_pipe(slot: &Fd) -> Option<usize> {
    match slot {
        Fd::Pipe { id, .. } => Some(*id),
        _ => None,
    }
}

fn splice_readable(slot: &Fd) -> bool {
    match slot {
        Fd::Pipe { writable, .. } | Fd::Console { writable, .. } => !*writable,
        Fd::File { accmode, .. } => *accmode != 1,
        Fd::Dir { .. } | Fd::Epoll { .. } => true,
        Fd::Udp { .. } | Fd::Tcp { .. } | Fd::Udp6 { .. } | Fd::Tcp6 { .. } | Fd::Nl { .. } => true,
    }
}

fn splice_writable(slot: &Fd) -> bool {
    match slot {
        Fd::Pipe { writable, .. } | Fd::Console { writable, .. } => *writable,
        Fd::File { accmode, .. } => *accmode != 0,
        Fd::Udp { .. } | Fd::Tcp { .. } | Fd::Udp6 { .. } | Fd::Tcp6 { .. } | Fd::Nl { .. } => true,
        Fd::Dir { .. } | Fd::Epoll { .. } => false,
    }
}

fn splice_is_file(slot: &Fd) -> bool {
    matches!(slot, Fd::File { .. })
}

/// Один шаг без ожидания. Канал здесь только смотрим: `hlt` снаружи.
fn splice_decide(fds: &Fds, req: &SpliceReq) -> Result<SpliceAct, u64> {
    let inn = fds.get(req.in_fd as usize).and_then(|s| s.as_ref()).ok_or(EBADF)?;
    let out = fds.get(req.out_fd as usize).and_then(|s| s.as_ref()).ok_or(EBADF)?;
    let in_pipe = splice_end_pipe(inn);
    let out_pipe = splice_end_pipe(out);
    if in_pipe.is_some() && req.off_in.is_some() {
        return Err(ESPIPE);
    }
    if out_pipe.is_some() && req.off_out.is_some() {
        return Err(ESPIPE);
    }
    if !splice_readable(inn) || !splice_writable(out) {
        return Err(EBADF);
    }
    let zero = SpliceOut {
        n: 0,
        in_off: req.off_in,
        out_off: req.off_out,
    };
    match (in_pipe, out_pipe) {
        (Some(ip), Some(op)) => {
            if ip == op {
                return Err(EINVAL);
            }
            let (have, writers, read_nb) = pipe_in_info(ip)?;
            let (space, readers, write_nb) = pipe_out_info(op)?;
            if readers == 0 {
                return Err(EPIPE);
            }
            let force = splice_flag_nb(req.flags) || read_nb || write_nb;
            if have == 0 {
                if writers == 0 {
                    return Ok(SpliceAct::Done(SpliceOut {
                        n: 0,
                        in_off: None,
                        out_off: None,
                    }));
                }
                if force {
                    return Err(EAGAIN);
                }
                return Ok(SpliceAct::WaitData(ip));
            }
            if space == 0 {
                if force {
                    return Err(EAGAIN);
                }
                return Ok(SpliceAct::WaitRoom(op));
            }
            Ok(SpliceAct::CopyPipes {
                from: ip,
                to: op,
                max_n: splice_cap(req.len, have.min(space)),
            })
        }
        (Some(ip), None) => {
            if !splice_is_file(out) {
                return Err(EINVAL);
            }
            let (fd_off, append) = match out {
                Fd::File { offset, append, .. } => (*offset, *append),
                _ => return Err(EINVAL),
            };
            if append {
                return Err(EINVAL);
            }
            let at = match req.off_out {
                Some(p) => p,
                None if fd_off > i64::MAX as u64 => return Err(EINVAL),
                None => fd_off as i64,
            };
            send_range_ok(at, req.len)?;
            let (have, writers, read_nb) = pipe_in_info(ip)?;
            let force = splice_flag_nb(req.flags) || read_nb;
            if have == 0 {
                if writers == 0 {
                    return Ok(SpliceAct::Done(SpliceOut {
                        n: 0,
                        in_off: None,
                        out_off: req.off_out,
                    }));
                }
                if force {
                    return Err(EAGAIN);
                }
                return Ok(SpliceAct::WaitData(ip));
            }
            if at as u64 >= DIRTY_CAP as u64 {
                return Err(EFBIG);
            }
            let room = DIRTY_CAP - at as usize;
            Ok(SpliceAct::ReadPipe {
                pipe: ip,
                force_nb: force,
                out_fd: req.out_fd,
                at: at as u64,
                move_off: req.off_out.is_none(),
                max_n: splice_cap(req.len, have.min(room).min(PIPE_CAP)),
                explicit: req.off_out,
            })
        }
        (None, Some(op)) => {
            if !splice_is_file(inn) {
                return Err(EINVAL);
            }
            let (name, fd_off, dirty) = match inn {
                Fd::File { name, offset, dirty, .. } => (name, *offset, dirty),
                _ => return Err(EINVAL),
            };
            let pos = match req.off_in {
                Some(p) => p,
                None if fd_off > i64::MAX as u64 => return Err(EINVAL),
                None => fd_off as i64,
            };
            send_range_ok(pos, req.len)?;
            let (space, readers, write_nb) = pipe_out_info(op)?;
            if readers == 0 {
                return Err(EPIPE);
            }
            let force = splice_flag_nb(req.flags) || write_nb;
            if space == 0 {
                if force {
                    return Err(EAGAIN);
                }
                return Ok(SpliceAct::WaitRoom(op));
            }
            let want = splice_cap(req.len, space.min(DIRTY_CAP));
            let bytes = send_file_slice(name, dirty, pos as u64, want as u64);
            if bytes.is_empty() {
                return Ok(SpliceAct::Done(zero));
            }
            Ok(SpliceAct::WritePipe {
                bytes,
                pipe: op,
                force_nb: force,
                in_fd: req.in_fd,
                name: name.clone(),
                pos: pos as u64,
                explicit: req.off_in,
            })
        }
        (None, None) => Err(EINVAL),
    }
}

fn splice_drive(
    mut with_fds: impl FnMut(&mut dyn FnMut(&mut Fds)),
    req: SpliceReq,
) -> Result<SpliceOut, u64> {
    loop {
        let mut act = None;
        with_fds(&mut |fds| {
            act = Some(splice_decide(fds, &req));
        });
        match act.ok_or(EBADF)? {
            Err(e) => return Err(e),
            Ok(SpliceAct::Done(done)) => return Ok(done),
            Ok(SpliceAct::WaitRoom(id)) => await_pipe_room(id)?,
            Ok(SpliceAct::WaitData(id)) => await_pipe_data(id)?,
            Ok(SpliceAct::WritePipe {
                bytes,
                pipe,
                force_nb,
                in_fd,
                name,
                pos,
                explicit,
            }) => {
                let n = pipe_write_flags(pipe, &bytes, force_nb);
                if (n as i64) < 0 {
                    return Err(n);
                }
                if explicit.is_none() && n > 0 {
                    with_fds(&mut |fds| {
                        bump_send_offset(fds, in_fd, &name, pos, n as usize);
                    });
                }
                let in_off = match explicit {
                    Some(b) if n > 0 => Some(b + n as i64),
                    Some(b) => Some(b),
                    None => None,
                };
                return Ok(SpliceOut {
                    n,
                    in_off,
                    out_off: None,
                });
            }
            Ok(SpliceAct::ReadPipe {
                pipe,
                force_nb,
                out_fd,
                at,
                move_off,
                max_n,
                explicit,
            }) => {
                let pulled = pipe_pull(pipe, max_n, force_nb)?;
                if pulled.is_empty() {
                    return Ok(SpliceOut {
                        n: 0,
                        in_off: None,
                        out_off: explicit,
                    });
                }
                let mut stored = Err(EBADF);
                with_fds(&mut |fds| {
                    stored = match fds.get_mut(out_fd as usize).and_then(|s| s.as_mut()) {
                        Some(slot) => write_file_at(slot, at, &pulled, move_off),
                        None => Err(EBADF),
                    };
                });
                match stored {
                    Err(e) => {
                        let _ = pipe_unget(pipe, &pulled);
                        return Err(e);
                    }
                    Ok(n) => {
                        if n < pulled.len() {
                            let _ = pipe_unget(pipe, &pulled[n..]);
                        }
                        return Ok(SpliceOut {
                            n: n as u64,
                            in_off: None,
                            out_off: explicit.map(|b| b + n as i64),
                        });
                    }
                }
            }
            Ok(SpliceAct::CopyPipes { from, to, max_n }) => {
                let pulled = pipe_pull(from, max_n, true)?;
                if pulled.is_empty() {
                    return Ok(SpliceOut {
                        n: 0,
                        in_off: None,
                        out_off: None,
                    });
                }
                let n = pipe_write_flags(to, &pulled, true);
                if (n as i64) < 0 {
                    let _ = pipe_unget(from, &pulled);
                    return Err(n);
                }
                if (n as usize) < pulled.len() {
                    let _ = pipe_unget(from, &pulled[n as usize..]);
                }
                return Ok(SpliceOut {
                    n,
                    in_off: None,
                    out_off: None,
                });
            }
        }
    }
}

/// `splice` по уже взятой таблице. Длина 0 — успех до флагов и до fd.
/// Замки не смотрятся. Канал может ждать уже после того, как таблица отпущена:
/// этот помощник сам не держит спинлок задачи.
#[cfg(test)]
pub(crate) fn splice_fds(
    tables: &mut [&mut Fds],
    in_which: usize,
    in_fd: u64,
    mut off_in: Option<&mut i64>,
    out_which: usize,
    out_fd: u64,
    mut off_out: Option<&mut i64>,
    len: u64,
    flags: u64,
) -> u64 {
    if len == 0 {
        return 0;
    }
    if flags & !SPLICE_F_ALL != 0 {
        return EINVAL;
    }
    if in_which != out_which {
        return EBADF;
    }
    let Some(table) = tables.get_mut(in_which) else {
        return EBADF;
    };
    let req = SpliceReq {
        in_fd,
        off_in: off_in.as_deref().copied(),
        out_fd,
        off_out: off_out.as_deref().copied(),
        len,
        flags,
    };
    match splice_drive(|cb| cb(*table), req) {
        Err(e) => e,
        Ok(done) => {
            if let (Some(slot), Some(pos)) = (off_in.as_mut(), done.in_off) {
                **slot = pos;
            }
            if let (Some(slot), Some(pos)) = (off_out.as_mut(), done.out_off) {
                **slot = pos;
            }
            done.n
        }
    }
}

/// Системный вызов 275. Длина 0 — 0 ещё до флагов и до задачи. Чужой флаг —
/// `EINVAL` до задачи. Указатель у канала — `ESPIPE` до чтения этого указателя.
fn sys_splice(in_fd: u64, off_in_ptr: u64, out_fd: u64, off_out_ptr: u64, len: u64, flags: u64) -> u64 {
    if len == 0 {
        return 0;
    }
    if flags & !SPLICE_F_ALL != 0 {
        return EINVAL;
    }
    let Some(mine) = task::with_current_task(|t| t.fds.clone()) else {
        return EPERM;
    };
    let peeked = {
        let guard = mine.lock();
        match guard.get(in_fd as usize).and_then(|s| s.as_ref()) {
            None => Err(EBADF),
            Some(inn) => match guard.get(out_fd as usize).and_then(|s| s.as_ref()) {
                None => Err(EBADF),
                Some(out) => {
                    if matches!(inn, Fd::Pipe { .. }) && off_in_ptr != 0 {
                        Err(ESPIPE)
                    } else if matches!(out, Fd::Pipe { .. }) && off_out_ptr != 0 {
                        Err(ESPIPE)
                    } else {
                        Ok(())
                    }
                }
            },
        }
    };
    if let Err(e) = peeked {
        return e;
    }
    let mut off_in = None;
    let mut off_out = None;
    if off_out_ptr != 0 {
        let mut raw = [0u8; 8];
        if !u_read(off_out_ptr, &mut raw) {
            return EFAULT;
        }
        off_out = Some(i64::from_le_bytes(raw));
    }
    if off_in_ptr != 0 {
        let mut raw = [0u8; 8];
        if !u_read(off_in_ptr, &mut raw) {
            return EFAULT;
        }
        off_in = Some(i64::from_le_bytes(raw));
    }
    let req = SpliceReq {
        in_fd,
        off_in,
        out_fd,
        off_out,
        len,
        flags,
    };
    let done = splice_drive(
        |cb| {
            let mut guard = mine.lock();
            cb(&mut *guard);
        },
        req,
    );
    match done {
        Err(e) => e,
        Ok(done) => {
            if let Some(pos) = done.out_off {
                if off_out_ptr != 0 && !u_write(off_out_ptr, &pos.to_le_bytes()) {
                    return EFAULT;
                }
            }
            if let Some(pos) = done.in_off {
                if off_in_ptr != 0 && !u_write(off_in_ptr, &pos.to_le_bytes()) {
                    return EFAULT;
                }
            }
            done.n
        }
    }
}

/// Вид конца `copy_file_range`. Каталог отдельно: `EISDIR` раньше, чем
/// «это не обычный файл».
enum CfrKind {
    File {
        name: String,
        offset: u64,
        accmode: u8,
        append: bool,
        len: u64,
    },
    Dir,
    Other,
}

fn cfr_kind(slot: &Fd) -> CfrKind {
    match slot {
        Fd::Dir { .. } => CfrKind::Dir,
        Fd::File {
            name,
            offset,
            accmode,
            append,
            dirty,
            ..
        } => {
            let len = if let Some(data) = dirty {
                data.len() as u64
            } else {
                let n = crate::fs::size_of(name);
                if n > 0 { n as u64 } else { 0 }
            };
            CfrKind::File {
                name: name.clone(),
                offset: *offset,
                accmode: *accmode,
                append: *append,
                len,
            }
        }
        _ => CfrKind::Other,
    }
}

/// `pos + count < pos` в беззнаковой арифметике, как у Linux для `loff_t + size_t`.
fn pos_overflows(pos: i64, count: u64) -> bool {
    (pos as u64).wrapping_add(count) < pos as u64
}

fn cfr_shorten_eof(pos: i64, size: u64, count: u64) -> u64 {
    if pos >= 0 && pos as u64 >= size {
        0
    } else if pos >= 0 {
        count.min(size - pos as u64)
    } else {
        count
    }
}

fn cfr_limit_out(pos: i64, count: u64) -> Result<u64, u64> {
    if pos >= DIRTY_CAP as i64 {
        return Err(EFBIG);
    }
    if pos >= 0 {
        Ok(count.min(DIRTY_CAP as u64 - pos as u64))
    } else {
        Ok(count)
    }
}

fn cfr_overlap(pos_in: i64, pos_out: i64, count: u64) -> bool {
    let end_out = (pos_out as u64).wrapping_add(count);
    let end_in = (pos_in as u64).wrapping_add(count);
    end_out > pos_in as u64 && (pos_out as u64) < end_in
}

fn cfr_verify(pos: i64, count: u64) -> Result<(), u64> {
    if (count as i64) < 0 || pos < 0 || pos.checked_add(count as i64).is_none() {
        return Err(EINVAL);
    }
    Ok(())
}

struct CfrDone {
    n: u64,
    in_word: Option<i64>,
    out_word: Option<i64>,
}

fn cfr_none() -> CfrDone {
    CfrDone {
        n: 0,
        in_word: None,
        out_word: None,
    }
}

/// Копия двух обычных файлов по уже взятой таблице. Замки не смотрятся.
/// `None` у смещения — двигать позицию этого fd. Длина 0 до флага и вида
/// файла не успех: пустой диапазон возвращается только после проверок.
fn copy_file_range_locked(
    fds: &mut Fds,
    in_fd: u64,
    off_in: Option<i64>,
    out_fd: u64,
    off_out: Option<i64>,
    len: u64,
    flags: u64,
) -> Result<CfrDone, u64> {
    if fds.get(in_fd as usize).and_then(|s| s.as_ref()).is_none() {
        return Err(EBADF);
    }
    if fds.get(out_fd as usize).and_then(|s| s.as_ref()).is_none() {
        return Err(EBADF);
    }
    if flags != 0 {
        return Err(EINVAL);
    }
    let in_kind = match fds.get(in_fd as usize).and_then(|s| s.as_ref()) {
        Some(slot) => cfr_kind(slot),
        None => return Err(EBADF),
    };
    let out_kind = match fds.get(out_fd as usize).and_then(|s| s.as_ref()) {
        Some(slot) => cfr_kind(slot),
        None => return Err(EBADF),
    };
    if matches!(in_kind, CfrKind::Dir) || matches!(out_kind, CfrKind::Dir) {
        return Err(EISDIR);
    }
    if matches!(in_kind, CfrKind::Other) || matches!(out_kind, CfrKind::Other) {
        return Err(EINVAL);
    }
    let CfrKind::File {
        name: in_name,
        offset: in_off_fd,
        accmode: in_acc,
        len: in_len,
        ..
    } = in_kind
    else {
        return Err(EINVAL);
    };
    let CfrKind::File {
        name: out_name,
        offset: out_off_fd,
        accmode: out_acc,
        append,
        ..
    } = out_kind
    else {
        return Err(EINVAL);
    };
    if in_acc == 1 || out_acc == 0 || append {
        return Err(EBADF);
    }
    let pos_in = off_in.unwrap_or(in_off_fd as i64);
    let pos_out = off_out.unwrap_or(out_off_fd as i64);
    if pos_overflows(pos_in, len) || pos_overflows(pos_out, len) {
        return Err(EOVERFLOW);
    }
    let count = cfr_shorten_eof(pos_in, in_len, len);
    let count = cfr_limit_out(pos_out, count)?;
    if same_key(&file_key(&in_name), &file_key(&out_name)) && cfr_overlap(pos_in, pos_out, count)
    {
        return Err(EINVAL);
    }
    cfr_verify(pos_in, count)?;
    cfr_verify(pos_out, count)?;
    if count == 0 {
        return Ok(cfr_none());
    }
    let bytes = match fds.get(in_fd as usize).and_then(|s| s.as_ref()) {
        Some(Fd::File { name, dirty, .. }) => send_file_slice(name, dirty, pos_in as u64, count),
        _ => return Err(EBADF),
    };
    if bytes.is_empty() {
        return Ok(cfr_none());
    }
    let n = match fds.get_mut(out_fd as usize).and_then(|s| s.as_mut()) {
        Some(slot) => write_file_at(slot, pos_out as u64, &bytes, false)?,
        None => return Err(EBADF),
    };
    if n == 0 {
        return Ok(cfr_none());
    }
    // Сначала вход, потом выход. Оба неявных смещения одного fd — это один
    // сдвиг на n: второй видит, что позиция уже уехала со снимка.
    if off_in.is_none() {
        bump_send_offset(fds, in_fd, &in_name, in_off_fd, n);
    }
    if off_out.is_none() {
        bump_send_offset(fds, out_fd, &out_name, out_off_fd, n);
    }
    Ok(CfrDone {
        n: n as u64,
        in_word: off_in.map(|p| p + n as i64),
        out_word: off_out.map(|p| p + n as i64),
    })
}

/// `copy_file_range` по уже взятой таблице. Замки не смотрятся и вызов не ждёт.
#[cfg(test)]
pub(crate) fn copy_file_range_fds(
    fds: &mut Fds,
    in_fd: u64,
    mut off_in: Option<&mut i64>,
    out_fd: u64,
    mut off_out: Option<&mut i64>,
    len: u64,
    flags: u64,
) -> u64 {
    let in_copy = off_in.as_deref().copied();
    let out_copy = off_out.as_deref().copied();
    match copy_file_range_locked(fds, in_fd, in_copy, out_fd, out_copy, len, flags) {
        Err(e) => e,
        Ok(done) => {
            if let (Some(slot), Some(pos)) = (off_in.as_mut(), done.in_word) {
                **slot = pos;
            }
            if let (Some(slot), Some(pos)) = (off_out.as_mut(), done.out_word) {
                **slot = pos;
            }
            done.n
        }
    }
}

/// Системный вызов 326. Без задачи — `EPERM` ещё до флагов, указателей и
/// длины 0. Плохой указатель — `EFAULT` только когда оба fd уже есть.
fn sys_copy_file_range(
    in_fd: u64,
    off_in_ptr: u64,
    out_fd: u64,
    off_out_ptr: u64,
    len: u64,
    flags: u64,
) -> u64 {
    let Some(mine) = task::with_current_task(|t| t.fds.clone()) else {
        return EPERM;
    };
    {
        let guard = mine.lock();
        if guard.get(in_fd as usize).and_then(|s| s.as_ref()).is_none() {
            return EBADF;
        }
        if guard.get(out_fd as usize).and_then(|s| s.as_ref()).is_none() {
            return EBADF;
        }
    }
    let mut off_in = None;
    let mut off_out = None;
    if off_in_ptr != 0 {
        let mut raw = [0u8; 8];
        if !u_read(off_in_ptr, &mut raw) {
            return EFAULT;
        }
        off_in = Some(i64::from_le_bytes(raw));
    }
    if off_out_ptr != 0 {
        let mut raw = [0u8; 8];
        if !u_read(off_out_ptr, &mut raw) {
            return EFAULT;
        }
        off_out = Some(i64::from_le_bytes(raw));
    }
    let done = {
        let mut guard = mine.lock();
        copy_file_range_locked(&mut guard, in_fd, off_in, out_fd, off_out, len, flags)
    };
    match done {
        Err(e) => e,
        Ok(done) => {
            if done.n == 0 {
                return 0;
            }
            let mut fault = false;
            if let Some(pos) = done.in_word {
                if off_in_ptr != 0 && !u_write(off_in_ptr, &pos.to_le_bytes()) {
                    fault = true;
                }
            }
            if let Some(pos) = done.out_word {
                if off_out_ptr != 0 && !u_write(off_out_ptr, &pos.to_le_bytes()) {
                    fault = true;
                }
            }
            if fault { EFAULT } else { done.n }
        }
    }
}

fn sys_rwv(fd: u64, iov: u64, iovcnt: u64, write: bool) -> u64 {
    if iovcnt == 0 || iovcnt > 1024 {
        return EINVAL;
    }
    let mut total = 0u64;
    for i in 0..iovcnt {
        let mut raw = [0u8; 16];
        if !u_read(iov + i * 16, &mut raw) {
            return if total > 0 { total } else { EFAULT };
        }
        let base = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if len == 0 {
            continue;
        }
        let r = if write {
            sys_write(fd, base, len)
        } else {
            sys_read(fd, base, len)
        };
        if (r as i64) < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
        if r < len {
            break;
        }
    }
    total
}

fn sys_dup(fd: u64) -> u64 {
    match with_fd(fd, |f| f.clone_fd()) {
        Ok(clone) => {
            let mut slot = Some(clone);
            with_current_fds(|fds| alloc_fd(&mut slot, fds, false)).unwrap_or(EMFILE)
        }
        Err(e) => e,
    }
}

fn sys_dup2(old: u64, new: u64) -> u64 {
    // Совпадение номеров не трогает FD_CLOEXEC. У dup3 это EINVAL.
    if old == new {
        return match with_fd(old, |_| ()) {
            Ok(()) => old,
            Err(e) => e,
        };
    }
    sys_dup3(old, new, 0)
}

fn sys_dup3(old: u64, new: u64, flags: u64) -> u64 {
    const O_CLOEXEC: u64 = 0x80000;
    // Linux смотрит флаги и совпадение номеров раньше fd.
    if flags & !O_CLOEXEC != 0 {
        return EINVAL;
    }
    if old == new {
        return EINVAL;
    }
    if new >= 64 {
        return EMFILE;
    }
    let cloexec = flags & O_CLOEXEC != 0;
    match with_fd(old, |f| f.clone_fd()) {
        Ok(clone) => {
            // Замыкание забирает копию только если таблица есть. Иначе ссылку
            // надо отпустить: Drop у Fd этого не делает.
            let mut slot = Some(clone);
            let placed = with_current_fds(|fds| {
                let clone = slot.take().expect("dup clone");
                let owner = fds.lock_owner();
                (place_dup(fds, new, clone, cloexec), owner)
            });
            match placed {
                Ok((prev, owner)) => {
                    // Ошибка сброса не отменяет уже выданный номер.
                    // Вытесненный номер — close: POSIX-замки этого файла снимаются.
                    if let Some(prev) = prev {
                        let _ = finish_close(prev, new, owner);
                    }
                    new
                }
                Err(e) => {
                    if let Some(left) = slot.take() {
                        release_clone(left);
                    }
                    e
                }
            }
        }
        Err(e) => e,
    }
}

/// Поставить копию на номер `new`. Прежний описатель возвращается вызывающему,
/// чтобы закрыть его уже без лока таблицы.
fn place_dup(fds: &mut Fds, new: u64, clone: Fd, cloexec: bool) -> Option<Fd> {
    let i = new as usize;
    if i >= fds.len() {
        fds.resize(i + 1, None);
    }
    let prev = fds[i].take();
    fds[i] = Some(clone);
    fds.set_cloexec(new, cloexec);
    prev
}

/// Снять лишнюю ссылку, если копия дескриптора так и не встала в таблицу.
fn release_clone(fd: Fd) {
    match fd {
        Fd::Pipe { id, writable } => pipe_close_end(id, writable),
        Fd::Udp { id } => crate::net::udp_close(id),
        Fd::Tcp { id } => crate::net::tcp_close(id),
        Fd::Udp6 { id } => crate::net6::udp_close(id),
        Fd::Tcp6 { id } => crate::net6::tcp_close(id),
        Fd::Nl { id } => crate::netlink::close(id),
        Fd::Epoll { id } => epoll_decref(id),
        _ => {}
    }
}

/// Наименьший свободный номер `>= min`. Пустые щели до `min` не занимаются.
fn dup_at_least(fds: &mut Fds, slot: &mut Option<Fd>, min: u64, cloexec: bool) -> u64 {
    if min >= 64 {
        return EMFILE;
    }
    let start = min as usize;
    for i in start..fds.len() {
        if fds[i].is_none() {
            fds[i] = slot.take();
            fds.set_cloexec(i as u64, cloexec);
            return i as u64;
        }
    }
    while fds.len() < start {
        fds.push(None);
    }
    if fds.len() >= 64 {
        return EMFILE;
    }
    fds.push(slot.take());
    let i = (fds.len() - 1) as u64;
    fds.set_cloexec(i, cloexec);
    i
}

fn pipe_end_nonblock(id: usize, writable: bool) -> bool {
    let pipes = PIPES.lock();
    pipes
        .get(id)
        .and_then(|p| p.as_ref())
        .map(|p| if writable { p.write_nb } else { p.read_nb })
        .unwrap_or(false)
}

fn pipe_set_nonblock(id: usize, writable: bool, on: bool) -> u64 {
    let mut pipes = PIPES.lock();
    let Some(p) = pipes.get_mut(id).and_then(|p| p.as_mut()) else {
        return EBADF;
    };
    if writable {
        p.write_nb = on;
    } else {
        p.read_nb = on;
    }
    0
}

fn epoll_nonblock(id: usize) -> bool {
    with_epolls(|tab| {
        tab.get(id)
            .and_then(|s| s.as_ref())
            .map(|s| s.nonblock)
            .unwrap_or(false)
    })
}

fn epoll_set_nonblock(id: usize, on: bool) -> u64 {
    with_epolls(|tab| {
        let Some(set) = tab.get_mut(id).and_then(|s| s.as_mut()) else {
            return EBADF;
        };
        set.nonblock = on;
        0
    })
}

/// Куда дописать `O_NONBLOCK`, если он не лежит прямо в `Fd`.
enum FlFollow {
    Done,
    Pipe(usize, bool),
    Udp(usize),
    Tcp(usize),
    Udp6(usize),
    Tcp6(usize),
    Nl(usize),
    Epoll(usize),
    Reject(u64),
}

/// `O_ACCMODE` не пишется. `O_APPEND` — только файл. Остальное отвергает
/// вызывающий ещё до поиска fd.
fn apply_setfl(f: &mut Fd, append: bool, nonblock: bool) -> FlFollow {
    match f {
        Fd::File {
            append: slot,
            nonblock: nb,
            ..
        } => {
            *slot = append;
            *nb = nonblock;
            FlFollow::Done
        }
        _ if append => FlFollow::Reject(EINVAL),
        Fd::Dir { nonblock: nb, .. } => {
            *nb = nonblock;
            FlFollow::Done
        }
        Fd::Console { nonblock: nb, .. } => {
            *nb = nonblock;
            FlFollow::Done
        }
        Fd::Pipe { id, writable } => FlFollow::Pipe(*id, *writable),
        Fd::Udp { id } => FlFollow::Udp(*id),
        Fd::Tcp { id } => FlFollow::Tcp(*id),
        Fd::Udp6 { id } => FlFollow::Udp6(*id),
        Fd::Tcp6 { id } => FlFollow::Tcp6(*id),
        Fd::Nl { id } => FlFollow::Nl(*id),
        Fd::Epoll { id } => FlFollow::Epoll(*id),
    }
}

fn fd_status_flags(f: &Fd) -> u64 {
    match f {
        Fd::File {
            accmode,
            append,
            nonblock,
            sync,
            ..
        } => {
            (*accmode as u64)
                | if *append { 0x400 } else { 0 }
                | if *nonblock { 0x800 } else { 0 }
                | *sync
        }
        Fd::Dir { nonblock, .. } => {
            if *nonblock {
                0x800
            } else {
                0
            }
        }
        Fd::Console { writable, nonblock, .. } => {
            *writable as u64 | if *nonblock { 0x800 } else { 0 }
        }
        Fd::Pipe { id, writable } => {
            *writable as u64 | if pipe_end_nonblock(*id, *writable) { 0x800 } else { 0 }
        }
        Fd::Udp { id } => 2 | if crate::net::udp_nonblock(*id) { 0x800 } else { 0 },
        Fd::Tcp { id } => 1 | if crate::net::tcp_nonblock(*id) { 0x800 } else { 0 },
        Fd::Udp6 { id } => 2 | if crate::net6::udp_nonblock(*id) { 0x800 } else { 0 },
        Fd::Tcp6 { id } => 1 | if crate::net6::tcp_nonblock(*id) { 0x800 } else { 0 },
        Fd::Nl { id } => {
            crate::netlink::sock_type(*id).unwrap_or(0) as u64
                | if crate::netlink::nonblock(*id) { 0x800 } else { 0 }
        }
        Fd::Epoll { id } => 2 | if epoll_nonblock(*id) { 0x800 } else { 0 },
    }
}

fn sys_setfl(fd: u64, append: bool, nonblock: bool) -> u64 {
    let follow = match with_fd(fd, |f| apply_setfl(f, append, nonblock)) {
        Ok(follow) => follow,
        Err(e) => return e,
    };
    match follow {
        FlFollow::Done => 0,
        FlFollow::Reject(e) => e,
        FlFollow::Pipe(id, writable) => pipe_set_nonblock(id, writable, nonblock),
        FlFollow::Udp(id) => match crate::net::udp_set_nonblock(id, nonblock) {
            Ok(()) => 0,
            Err(e) => neg_err(e),
        },
        FlFollow::Tcp(id) => match crate::net::tcp_set_nonblock(id, nonblock) {
            Ok(()) => 0,
            Err(e) => neg_err(e),
        },
        FlFollow::Udp6(id) => match crate::net6::udp_set_nonblock(id, nonblock) {
            Ok(()) => 0,
            Err(e) => neg_err(e),
        },
        FlFollow::Tcp6(id) => match crate::net6::tcp_set_nonblock(id, nonblock) {
            Ok(()) => 0,
            Err(e) => neg_err(e),
        },
        FlFollow::Nl(id) => match crate::netlink::set_nonblock(id, nonblock) {
            Ok(()) => 0,
            Err(e) => neg_err(e),
        },
        FlFollow::Epoll(id) => epoll_set_nonblock(id, nonblock),
    }
}

fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> u64 {
    match cmd {
        0 | 1030 => {
            // F_DUPFD и F_DUPFD_CLOEXEC (1030): копия с номером >= arg.
            // Обычный dup бит сбрасывает, CLOEXEC-вариант ставит.
            let cloexec = cmd == 1030;
            match with_fd(fd, |f| f.clone_fd()) {
                Ok(clone) => {
                    let mut slot = Some(clone);
                    let rc = with_current_fds(|fds| dup_at_least(fds, &mut slot, arg, cloexec))
                        .unwrap_or(EMFILE);
                    if let Some(left) = slot.take() {
                        release_clone(left);
                    }
                    rc
                }
                Err(e) => e,
            }
        }
        1 => with_current_fds(|fds| {
            // F_GETFD
            if (fd as usize) >= fds.len() || fds[fd as usize].is_none() {
                return EBADF;
            }
            if fds.is_cloexec(fd) { 1 } else { 0 }
        })
        .unwrap_or(EBADF),
        2 => with_current_fds(|fds| {
            // F_SETFD: ядро хранит только FD_CLOEXEC (бит 0).
            if (fd as usize) >= fds.len() || fds[fd as usize].is_none() {
                return EBADF;
            }
            fds.set_cloexec(fd, arg & 1 != 0);
            0
        })
        .unwrap_or(EBADF),
        3 => with_fd(fd, |f| fd_status_flags(f)).unwrap_or(EBADF), // F_GETFL
        4 => {
            // F_SETFL. Чужой бит — до поиска fd. O_ACCMODE программы игнорируют:
            // обычный ход это GETFL | O_NONBLOCK.
            const O_ACCMODE: u64 = 3;
            const O_APPEND: u64 = 0x400;
            const O_NONBLOCK: u64 = 0x800;
            if arg & !(O_ACCMODE | O_APPEND | O_NONBLOCK) != 0 {
                return EINVAL;
            }
            sys_setfl(fd, arg & O_APPEND != 0, arg & O_NONBLOCK != 0)
        }
        // F_GETLK/F_SETLK/F_SETLKW, те же 64-битные номера и F_OFD_*.
        5 | 12 | 6 | 13 | 7 | 14 | 36 | 37 | 38 => sys_fcntl_lock(fd, cmd, arg),
        _ => 0,
    }
}

/// `F_RDLCK` / `F_WRLCK` / `F_UNLCK` из `struct flock`.
pub(crate) const F_RDLCK: i16 = 0;
pub(crate) const F_WRLCK: i16 = 1;
pub(crate) const F_UNLCK: i16 = 2;

/// Последний байт, который ещё умеет `loff_t`. `l_len == 0` доходит до него.
const OFFSET_MAX: i64 = i64::MAX;

/// Запрос `fcntl` без пользовательского указателя: тест зовёт его напрямую.
#[derive(Clone, Copy)]
pub(crate) struct RecLock {
    pub l_type: i16,
    pub l_whence: i16,
    pub l_start: i64,
    pub l_len: i64,
    /// Для `F_OFD_*` обязан быть 0, иначе `EINVAL`. POSIX это поле запроса не смотрит.
    pub l_pid: i32,
    /// Команда `F_OFD_*`: владелец — открытое описание, в ответе `l_pid` равен -1.
    pub ofd: bool,
}

/// Конфликтующий замок, как его пишет `F_GETLK`: `SEEK_SET`, длина 0 — до конца.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct RecHit {
    pub l_type: i16,
    pub l_start: i64,
    pub l_len: i64,
    pub l_pid: i32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RecAns {
    /// `F_SETLK` поставил или снял диапазон.
    Placed,
    /// `F_GETLK`: мешающего замка нет. В пользовательской структуре меняется
    /// только `l_type` на `F_UNLCK`.
    Clear,
    Blocked(RecHit),
}

/// Файл для списка замков. На ext2 ключ — inode, поэтому два имени одной
/// жёсткой ссылки делят замки. Без тома или без inode — сам путь.
#[derive(Clone)]
enum FileKey {
    Ino(u32),
    Path(String),
}

fn file_key(path: &str) -> FileKey {
    if crate::ext2::mounted() {
        if let Some(ino) = crate::ext2::ino_of(path) {
            return FileKey::Ino(ino);
        }
    }
    FileKey::Path(String::from(path))
}

fn same_key(a: &FileKey, b: &FileKey) -> bool {
    match (a, b) {
        (FileKey::Ino(x), FileKey::Ino(y)) => x == y,
        (FileKey::Path(x), FileKey::Path(y)) => x == y,
        _ => false,
    }
}

#[derive(Clone)]
struct PosixLock {
    owner: u64,
    key: FileKey,
    start: i64,
    end: i64,
    kind: i16,
    pid: i32,
    is_ofd: bool,
}

/// Список берётся после таблицы fd и после поиска inode. Под ним таблицу
/// fd и `TASKS` не брать.
static POSIX_LOCKS: Mutex<Vec<PosixLock>> = Mutex::new(Vec::new());

fn posix_drop_owner(owner: u64) {
    if owner == 0 {
        return;
    }
    POSIX_LOCKS.lock().retain(|l| l.owner != owner);
}

fn posix_release_fd(owner: u64, fd: &Fd) {
    let path = match fd {
        Fd::File { name, .. } => name.clone(),
        Fd::Dir { prefix, .. } => prefix.clone(),
        _ => return,
    };
    let key = file_key(&path);
    POSIX_LOCKS
        .lock()
        .retain(|l| !(l.owner == owner && same_key(&l.key, &key)));
}

#[cfg(test)]
pub(crate) fn fcntl_record_count(owner: u64) -> usize {
    POSIX_LOCKS.lock().iter().filter(|l| l.owner == owner).count()
}

struct Prepared {
    key: FileKey,
    start: i64,
    end: i64,
    kind: i16,
    allows_read: bool,
    allows_write: bool,
}

fn resolve_range(
    whence: i16,
    offset: u64,
    size: i64,
    l_start: i64,
    l_len: i64,
) -> Result<(i64, i64), u64> {
    let base = match whence {
        0 => 0,
        1 => match i64::try_from(offset) {
            Ok(n) => n,
            Err(_) => return Err(EINVAL),
        },
        2 => size,
        _ => return Err(EINVAL),
    };
    let start0 = match base.checked_add(l_start) {
        Some(n) => n,
        None => return Err(EINVAL),
    };
    if start0 < 0 {
        return Err(EINVAL);
    }
    if l_len > 0 {
        let end = match start0.checked_add(l_len - 1) {
            Some(n) => n,
            None => return Err(EINVAL),
        };
        Ok((start0, end))
    } else if l_len < 0 {
        let start = match start0.checked_add(l_len) {
            Some(n) if n >= 0 => n,
            _ => return Err(EINVAL),
        };
        Ok((start, start0 - 1))
    } else {
        Ok((start0, OFFSET_MAX))
    }
}

fn prepare_record(fd: &Fd, req: &RecLock) -> Result<Prepared, u64> {
    if req.l_type != F_RDLCK && req.l_type != F_WRLCK && req.l_type != F_UNLCK {
        return Err(EINVAL);
    }
    let (offset, size, path, allows_read, allows_write) = match fd {
        Fd::File {
            name,
            offset,
            accmode,
            dirty,
            ..
        } => {
            let size = if let Some(data) = dirty {
                data.len() as i64
            } else {
                let n = crate::fs::size_of(name);
                if n < 0 { 0 } else { n as i64 }
            };
            (*offset, size, name.clone(), *accmode != 1, *accmode != 0)
        }
        Fd::Dir { prefix, .. } => {
            // У каталога нет байтовой позиции: `lseek` пускает только `SEEK_SET`.
            if req.l_whence != 0 {
                return Err(EINVAL);
            }
            (0, 0, prefix.clone(), true, false)
        }
        _ => return Err(EINVAL),
    };
    let (start, end) = resolve_range(req.l_whence, offset, size, req.l_start, req.l_len)?;
    Ok(Prepared {
        key: file_key(&path),
        start,
        end,
        kind: req.l_type,
        allows_read,
        allows_write,
    })
}

fn ranges_overlap(a0: i64, a1: i64, b0: i64, b1: i64) -> bool {
    a0 <= b1 && b0 <= a1
}

fn ranges_touch(a0: i64, a1: i64, b0: i64, b1: i64) -> bool {
    if ranges_overlap(a0, a1, b0, b1) {
        return true;
    }
    (a1 < OFFSET_MAX && a1 + 1 == b0) || (b1 < OFFSET_MAX && b1 + 1 == a0)
}

fn hit_of(lock: &PosixLock) -> RecHit {
    let l_len = if lock.end == OFFSET_MAX {
        0
    } else {
        lock.end - lock.start + 1
    };
    RecHit {
        l_type: lock.kind,
        l_start: lock.start,
        l_len,
        l_pid: if lock.is_ofd { -1 } else { lock.pid },
    }
}

fn subtract_range(locks: &mut Vec<PosixLock>, owner: u64, key: &FileKey, cut0: i64, cut1: i64) {
    let mut i = 0;
    while i < locks.len() {
        if locks[i].owner != owner || !same_key(&locks[i].key, key) {
            i += 1;
            continue;
        }
        let a0 = locks[i].start;
        let a1 = locks[i].end;
        if cut1 < a0 || cut0 > a1 {
            i += 1;
            continue;
        }
        if cut0 <= a0 && cut1 >= a1 {
            locks.remove(i);
            continue;
        }
        if cut0 > a0 && cut1 < a1 {
            let mut right = locks[i].clone();
            right.start = cut1 + 1;
            locks[i].end = cut0 - 1;
            locks.insert(i + 1, right);
            i += 2;
            continue;
        }
        if cut0 <= a0 {
            locks[i].start = cut1 + 1;
            i += 1;
            continue;
        }
        locks[i].end = cut0 - 1;
        i += 1;
    }
}

fn merge_owner(locks: &mut Vec<PosixLock>, owner: u64, key: &FileKey) {
    loop {
        let mut merged = false;
        let mut i = 0;
        while i < locks.len() {
            if locks[i].owner != owner || !same_key(&locks[i].key, key) {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < locks.len() {
                let touch = locks[j].owner == owner
                    && same_key(&locks[j].key, key)
                    && locks[j].kind == locks[i].kind
                    && ranges_touch(locks[i].start, locks[i].end, locks[j].start, locks[j].end);
                if touch {
                    let other = locks.remove(j);
                    if other.start < locks[i].start {
                        locks[i].start = other.start;
                    }
                    locks[i].end = if other.end == OFFSET_MAX || locks[i].end == OFFSET_MAX {
                        OFFSET_MAX
                    } else {
                        locks[i].end.max(other.end)
                    };
                    merged = true;
                    break;
                }
                j += 1;
            }
            if merged {
                break;
            }
            i += 1;
        }
        if !merged {
            break;
        }
    }
}

fn apply_record(
    owner: u64,
    pid: i32,
    get: bool,
    is_ofd: bool,
    prep: Prepared,
) -> Result<RecAns, u64> {
    if !get && prep.kind != F_UNLCK {
        let ok = if prep.kind == F_RDLCK {
            prep.allows_read
        } else {
            prep.allows_write
        };
        if !ok {
            return Err(EBADF);
        }
    }
    let mut locks = POSIX_LOCKS.lock();
    if prep.kind != F_UNLCK {
        let blocked = locks
            .iter()
            .find(|l| {
                l.owner != owner
                    && same_key(&l.key, &prep.key)
                    && ranges_overlap(l.start, l.end, prep.start, prep.end)
                    && (l.kind == F_WRLCK || prep.kind == F_WRLCK)
            })
            .map(hit_of);
        if let Some(hit) = blocked {
            if get {
                return Ok(RecAns::Blocked(hit));
            }
            return Err(EAGAIN);
        }
    }
    if get {
        return Ok(RecAns::Clear);
    }
    subtract_range(&mut locks, owner, &prep.key, prep.start, prep.end);
    if prep.kind != F_UNLCK {
        locks.push(PosixLock {
            owner,
            key: prep.key.clone(),
            start: prep.start,
            end: prep.end,
            kind: prep.kind,
            pid,
            is_ofd,
        });
        merge_owner(&mut locks, owner, &prep.key);
        if let Some(lock) = locks.iter_mut().find(|l| {
            l.owner == owner
                && same_key(&l.key, &prep.key)
                && l.kind == prep.kind
                && l.start <= prep.start
                && prep.start <= l.end
        }) {
            lock.pid = pid;
        }
    }
    Ok(RecAns::Placed)
}

/// Одна попытка замка диапазона. Не ждёт. `get` — `F_GETLK` или `F_OFD_GETLK`.
/// `owner` для POSIX — таблица fd, для OFD — номер открытого описания.
/// Одинаковый номер свой диапазон заменяет. Другой конфликтует, и POSIX
/// с OFD конфликтуют друг с другом: номера из одного счётчика не совпадают.
pub(crate) fn fcntl_record_in(
    fds: &Fds,
    fd: u64,
    owner: u64,
    pid: i32,
    get: bool,
    req: &RecLock,
) -> Result<RecAns, u64> {
    let Some(slot) = fds.get(fd as usize).and_then(|s| s.as_ref()) else {
        return Err(EBADF);
    };
    let prep = prepare_record(slot, req)?;
    // Нет fd — `EBADF` выше. Канал и сокет — `EINVAL` из `prepare_record`.
    // Ненулевой `l_pid` отвергаем только у настоящего файла или каталога.
    if req.ofd && req.l_pid != 0 {
        return Err(EINVAL);
    }
    apply_record(owner, pid, get, req.ofd, prep)
}

fn le_i16(raw: &[u8], at: usize) -> i16 {
    i16::from_le_bytes([raw[at], raw[at + 1]])
}

fn le_i64(raw: &[u8], at: usize) -> i64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&raw[at..at + 8]);
    i64::from_le_bytes(b)
}

/// `struct flock` x86_64: 32 байта. `l_start` на 8, `l_len` на 16, `l_pid` на 24.
fn read_rec(ptr: u64) -> Option<RecLock> {
    let mut raw = [0u8; 32];
    if !u_read(ptr, &mut raw) {
        return None;
    }
    Some(RecLock {
        l_type: le_i16(&raw, 0),
        l_whence: le_i16(&raw, 2),
        l_start: le_i64(&raw, 8),
        l_len: le_i64(&raw, 16),
        l_pid: i32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]),
        ofd: false,
    })
}

fn write_rec(ptr: u64, ans: &RecAns) -> bool {
    let mut raw = [0u8; 32];
    if !u_read(ptr, &mut raw) {
        return false;
    }
    match ans {
        RecAns::Placed => return true,
        RecAns::Clear => raw[0..2].copy_from_slice(&F_UNLCK.to_le_bytes()),
        RecAns::Blocked(hit) => {
            raw[0..2].copy_from_slice(&hit.l_type.to_le_bytes());
            raw[2..4].copy_from_slice(&0i16.to_le_bytes());
            raw[8..16].copy_from_slice(&hit.l_start.to_le_bytes());
            raw[16..24].copy_from_slice(&hit.l_len.to_le_bytes());
            raw[24..28].copy_from_slice(&hit.l_pid.to_le_bytes());
        }
    }
    u_write(ptr, &raw)
}

fn sys_fcntl_lock(fd: u64, cmd: u64, arg: u64) -> u64 {
    let (arc, tid) = match task::with_current_task(|t| (t.fds.clone(), t.tid)) {
        Some(v) => v,
        None => return EPERM,
    };
    let Some(mut req) = read_rec(arg) else {
        return EFAULT;
    };
    let get = cmd == 5 || cmd == 12 || cmd == 36;
    let wait = cmd == 7 || cmd == 14 || cmd == 38;
    let ofd_cmd = cmd == 36 || cmd == 37 || cmd == 38;
    req.ofd = ofd_cmd;
    let pid = i32::try_from(tid).unwrap_or(i32::MAX);
    loop {
        let rc = {
            let guard = arc.lock();
            // OFD: владелец — описание, пока таблица ещё взята. Канала и
            // сокета в этом номере нет, `prepare_record` отдаст `EINVAL`.
            let owner = if ofd_cmd {
                guard
                    .get(fd as usize)
                    .and_then(|slot| slot.as_ref())
                    .and_then(fd_ofd_id)
                    .unwrap_or(0)
            } else {
                guard.lock_owner()
            };
            fcntl_record_in(&guard, fd, owner, pid, get, &req)
        };
        match rc {
            Err(e) if e == EAGAIN && wait => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return EINTR;
                }
                x86_64::instructions::hlt();
            }
            Err(e) => return e,
            Ok(RecAns::Placed) => return 0,
            Ok(ans) => return if write_rec(arg, &ans) { 0 } else { EFAULT },
        }
    }
}

/// Linux `LOCK_*` из `flock(2)`.
pub(crate) const LOCK_SH: u8 = 1;
pub(crate) const LOCK_EX: u8 = 2;
pub(crate) const LOCK_NB: u8 = 4;
pub(crate) const LOCK_UN: u8 = 8;

fn flock_op(cmd: u64) -> Result<u8, u64> {
    const KNOWN: u64 = (LOCK_SH as u64) | (LOCK_EX as u64) | (LOCK_NB as u64) | (LOCK_UN as u64);
    if cmd & !KNOWN != 0 {
        return Err(EINVAL);
    }
    let op = (cmd as u8) & !LOCK_NB;
    if op != LOCK_SH && op != LOCK_EX && op != LOCK_UN {
        return Err(EINVAL);
    }
    Ok(op)
}

enum Share {
    Ofd(Arc<Ofd>),
    Pipe(usize, bool),
    Udp(usize),
    Tcp(usize),
    Udp6(usize),
    Tcp6(usize),
    Nl(usize),
    Epoll(usize),
}

enum Obj {
    Name(String),
    Pipe(usize),
    Udp(usize),
    Tcp(usize),
    Udp6(usize),
    Tcp6(usize),
    Nl(usize),
    Epoll(usize),
    Console,
}

fn fd_share(f: &Fd) -> Share {
    match f {
        Fd::File { ofd, .. } | Fd::Dir { ofd, .. } | Fd::Console { ofd, .. } => {
            Share::Ofd(ofd.clone())
        }
        Fd::Pipe { id, writable } => Share::Pipe(*id, *writable),
        Fd::Udp { id } => Share::Udp(*id),
        Fd::Tcp { id } => Share::Tcp(*id),
        Fd::Udp6 { id } => Share::Udp6(*id),
        Fd::Tcp6 { id } => Share::Tcp6(*id),
        Fd::Nl { id } => Share::Nl(*id),
        Fd::Epoll { id } => Share::Epoll(*id),
    }
}

fn fd_obj(f: &Fd) -> Obj {
    match f {
        Fd::File { name, .. } | Fd::Dir { prefix: name, .. } => Obj::Name(name.clone()),
        Fd::Pipe { id, .. } => Obj::Pipe(*id),
        Fd::Udp { id } => Obj::Udp(*id),
        Fd::Tcp { id } => Obj::Tcp(*id),
        Fd::Udp6 { id } => Obj::Udp6(*id),
        Fd::Tcp6 { id } => Obj::Tcp6(*id),
        Fd::Nl { id } => Obj::Nl(*id),
        Fd::Epoll { id } => Obj::Epoll(*id),
        Fd::Console { .. } => Obj::Console,
    }
}

fn same_share(a: &Share, b: &Share) -> bool {
    match (a, b) {
        (Share::Ofd(x), Share::Ofd(y)) => Arc::ptr_eq(x, y),
        (Share::Pipe(i, w), Share::Pipe(j, v)) => i == j && w == v,
        (Share::Udp(i), Share::Udp(j))
        | (Share::Tcp(i), Share::Tcp(j))
        | (Share::Udp6(i), Share::Udp6(j))
        | (Share::Tcp6(i), Share::Tcp6(j))
        | (Share::Nl(i), Share::Nl(j))
        | (Share::Epoll(i), Share::Epoll(j)) => i == j,
        _ => false,
    }
}

fn same_obj(a: &Obj, b: &Obj) -> bool {
    match (a, b) {
        (Obj::Name(x), Obj::Name(y)) => same_file(x, y),
        (Obj::Pipe(i), Obj::Pipe(j))
        | (Obj::Udp(i), Obj::Udp(j))
        | (Obj::Tcp(i), Obj::Tcp(j))
        | (Obj::Udp6(i), Obj::Udp6(j))
        | (Obj::Tcp6(i), Obj::Tcp6(j))
        | (Obj::Nl(i), Obj::Nl(j))
        | (Obj::Epoll(i), Obj::Epoll(j)) => i == j,
        (Obj::Console, Obj::Console) => true,
        _ => false,
    }
}

fn pipe_flock(id: usize, writable: bool) -> Option<u8> {
    let pipes = PIPES.lock();
    pipes.get(id).and_then(|p| p.as_ref()).map(|p| {
        if writable {
            p.write_flock
        } else {
            p.read_flock
        }
    })
}

fn pipe_set_flock(id: usize, writable: bool, mode: u8) -> bool {
    let mut pipes = PIPES.lock();
    let Some(p) = pipes.get_mut(id).and_then(|p| p.as_mut()) else {
        return false;
    };
    if writable {
        p.write_flock = mode;
    } else {
        p.read_flock = mode;
    }
    true
}

fn epoll_flock(id: usize) -> Option<u8> {
    with_epolls(|tab| tab.get(id).and_then(|s| s.as_ref()).map(|s| s.flock))
}

fn epoll_set_flock(id: usize, mode: u8) -> bool {
    with_epolls(|tab| {
        if let Some(set) = tab.get_mut(id).and_then(|s| s.as_mut()) {
            set.flock = mode;
            true
        } else {
            false
        }
    })
}

fn share_mode(s: &Share) -> Option<u8> {
    match s {
        Share::Ofd(o) => Some(o.mode.load(Ordering::Relaxed)),
        Share::Pipe(id, w) => pipe_flock(*id, *w),
        Share::Udp(id) => Some(crate::net::udp_flock(*id)),
        Share::Tcp(id) => Some(crate::net::tcp_flock(*id)),
        Share::Udp6(id) => Some(crate::net6::udp_flock(*id)),
        Share::Tcp6(id) => Some(crate::net6::tcp_flock(*id)),
        Share::Nl(id) => Some(crate::netlink::flock(*id)),
        Share::Epoll(id) => epoll_flock(*id),
    }
}

fn share_set(s: &Share, mode: u8) -> bool {
    match s {
        Share::Ofd(o) => {
            o.mode.store(mode, Ordering::Relaxed);
            true
        }
        Share::Pipe(id, w) => pipe_set_flock(*id, *w, mode),
        Share::Udp(id) => crate::net::udp_set_flock(*id, mode),
        Share::Tcp(id) => crate::net::tcp_set_flock(*id, mode),
        Share::Udp6(id) => crate::net6::udp_set_flock(*id, mode),
        Share::Tcp6(id) => crate::net6::tcp_set_flock(*id, mode),
        Share::Nl(id) => crate::netlink::set_flock(*id, mode),
        Share::Epoll(id) => epoll_set_flock(*id, mode),
    }
}

fn denies(held: u8, want: u8) -> bool {
    match want {
        LOCK_SH => held == LOCK_EX,
        LOCK_EX => held == LOCK_SH || held == LOCK_EX,
        _ => false,
    }
}

/// Одна попытка `flock` по уже собранным таблицам. Не ждёт.
/// `which` — таблица номера `fd`. Чужое описание того же объекта
/// конфликтует; то же описание (`dup`, fork) — нет.
pub(crate) fn flock_once(tables: &mut [&mut Fds], which: usize, fd: u64, op: u8) -> u64 {
    if op != LOCK_SH && op != LOCK_EX && op != LOCK_UN {
        return EINVAL;
    }
    if which >= tables.len() {
        return EBADF;
    }
    let (share, obj) = {
        let Some(slot) = tables[which].get(fd as usize).and_then(|s| s.as_ref()) else {
            return EBADF;
        };
        (fd_share(slot), fd_obj(slot))
    };
    if share_mode(&share).is_none() {
        return EBADF;
    }
    if op != LOCK_UN {
        for table in tables.iter() {
            for slot in table.iter().flatten() {
                let other = fd_share(slot);
                if same_share(&share, &other) {
                    continue;
                }
                if !same_obj(&obj, &fd_obj(slot)) {
                    continue;
                }
                if denies(share_mode(&other).unwrap_or(0), op) {
                    return EWOULDBLOCK;
                }
            }
        }
    }
    let mode = if op == LOCK_UN { 0 } else { op };
    if !share_set(&share, mode) {
        return EBADF;
    }
    0
}

/// Таблицы задач по адресу `Arc`, потом объект (`PIPES`, сокет, ext2 через
/// `same_file`). Иной порядок с `write` берёт fd и потом хранилище.
fn flock_current(fd: u64, op: u8) -> u64 {
    let mine = match task::with_current_task(|t| t.fds.clone()) {
        Some(t) => t,
        None => return EPERM,
    };
    let mut tables = task::fd_tables();
    tables.sort_by_key(|t| Arc::as_ptr(t) as usize);
    tables.dedup_by(|a, b| Arc::ptr_eq(a, b));
    let Some(which) = tables.iter().position(|t| Arc::ptr_eq(t, &mine)) else {
        return EPERM;
    };
    let mut guards = Vec::new();
    for t in &tables {
        guards.push(t.lock());
    }
    let mut refs: Vec<&mut Fds> = Vec::new();
    for g in &mut guards {
        refs.push(&mut **g);
    }
    flock_once(&mut refs, which, fd, op)
}

fn sys_flock(fd: u64, cmd: u64) -> u64 {
    let op = match flock_op(cmd) {
        Ok(op) => op,
        Err(e) => return e,
    };
    let nb = cmd & u64::from(LOCK_NB) != 0;
    if task::with_current_task(|_| ()).is_none() {
        return EPERM;
    }
    loop {
        let rc = flock_current(fd, op);
        if rc != EWOULDBLOCK || nb {
            return rc;
        }
        if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
            return EINTR;
        }
        x86_64::instructions::hlt();
    }
}

fn sys_getdents64(fd: u64, buf: u64, len: u64) -> u64 {
    let r = with_fd(fd, |f| match f {
        Fd::Dir { prefix, idx, .. } => {
            let names = crate::fs::list_dir(prefix);
            let is_root = prefix == "/";
            let mut written = 0u64;
            let mut i = *idx;
            while i < names.len() {
                let name = &names[i];
                // linux_dirent64: ino u64, off u64, reclen u16, type u8, name[] NUL.
                // Тип стоит в байте 18, сразу перед именем. NUL после имени
                // нельзя класть в тот же байт, иначе короткое имя теряет конец.
                let reclen = (19 + name.len() + 1 + 7) & !7;
                if written + reclen as u64 > len {
                    break;
                }
                let full = if is_root {
                    format!("/{}", name)
                } else {
                    format!("{}/{}", prefix, name)
                };
                let d_type = match crate::fs::mode_of(&full).unwrap_or(0) & S_IFMT {
                    S_IFDIR => 4u8,
                    S_IFLNK => 10u8,
                    _ => 8u8,
                };
                let mut ent = [0u8; 288];
                ent[0..8].copy_from_slice(&fake_ino(&full).to_le_bytes());
                ent[8..16].copy_from_slice(&((i as u64) + 1).to_le_bytes());
                ent[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
                ent[18] = d_type;
                ent[19..19 + name.len()].copy_from_slice(name.as_bytes());
                if !u_write(buf + written, &ent[..reclen]) {
                    return if written == 0 { EFAULT } else { written };
                }
                written += reclen as u64;
                i += 1;
            }
            *idx = i;
            written
        }
        _ => EBADF,
    });
    match r {
        Ok(v) => v,
        Err(e) => e,
    }
}

fn sys_pipe(fds_ptr: u64, flags: u64) -> u64 {
    const O_NONBLOCK: u64 = 0x800;
    const O_CLOEXEC: u64 = 0x80000;
    if fds_ptr == 0 {
        return EFAULT;
    }
    // Чужой бит — EINVAL. O_NONBLOCK ставится обоим концам.
    if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
        return EINVAL;
    }
    let (r, w) = new_pipe(flags & O_CLOEXEC != 0, flags & O_NONBLOCK != 0);
    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&(r as u32).to_le_bytes());
    raw[4..8].copy_from_slice(&(w as u32).to_le_bytes());
    if !u_write(fds_ptr, &raw) {
        return EFAULT;
    }
    0
}

fn sys_poll(fds: u64, nfds: u64, timeout: u64) -> u64 {
    if nfds == 0 || nfds > 64 {
        return EINVAL;
    }
    let deadline = if timeout > 0 {
        Some(crate::interrupts::uptime_ms() + timeout)
    } else {
        None
    };
    loop {
        let mut ready = 0u64;
        for i in 0..nfds {
            let mut raw = [0u8; 8];
            if !u_read(fds + i * 8, &mut raw) {
                return EFAULT;
            }
            let fd = i32::from_le_bytes(raw[0..4].try_into().unwrap());
            let events = i16::from_le_bytes(raw[4..6].try_into().unwrap());
            if fd < 0 {
                continue;
            }
            let revents = poll_ready(fd as u64, events);
            if !u_write(fds + i * 8 + 6, &revents.to_le_bytes()) {
                return EFAULT;
            }
            if revents != 0 {
                ready += 1;
            }
        }
        if ready > 0 {
            return ready;
        }
        match deadline {
            Some(d) if crate::interrupts::uptime_ms() >= d => return 0,
            _ => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return EINTR;
                }
                x86_64::instructions::hlt();
            }
        }
    }
}

fn poll_ready(fd: u64, events: i16) -> i16 {
    match with_current_fds(|fds| ready_locked(fds, fd, events, 0)) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

/// Готовность fd по уже захваченной таблице. `depth` обрывает цикл epoll→epoll.
fn ready_locked(fds: &[Option<Fd>], fd: u64, events: i16, depth: u8) -> i16 {
    const POLLIN: i16 = 1;
    const POLLOUT: i16 = 4;
    let Some(f) = fds.get(fd as usize).and_then(|x| x.as_ref()) else {
        return 0;
    };
    let mut revents = 0i16;
    match f {
        Fd::Console { writable, .. } => {
            if !writable && events & POLLIN != 0 && crate::input::with_input(|q| q.len() > 0) {
                revents |= POLLIN;
            }
            if *writable && events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
        }
        Fd::File { .. } | Fd::Dir { .. } => {
            revents |= events & (POLLIN | POLLOUT);
        }
        Fd::Pipe { id, writable } => {
            let pipes = PIPES.lock();
            if let Some(Some(p)) = pipes.get(*id) {
                if !writable && p.len > 0 && events & POLLIN != 0 {
                    revents |= POLLIN;
                }
                if *writable && events & POLLOUT != 0 {
                    revents |= POLLOUT;
                }
            }
        }
        Fd::Udp { id } => {
            if events & POLLIN != 0 && crate::net::udp_pending(*id) {
                revents |= POLLIN;
            }
            if events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
        }
        Fd::Tcp { id } => {
            if events & POLLIN != 0 && crate::net::tcp_pending(*id) {
                revents |= POLLIN;
            }
            if events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
        }
        Fd::Udp6 { id } => {
            if events & POLLIN != 0 && crate::net6::udp_pending(*id) {
                revents |= POLLIN;
            }
            if events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
        }
        Fd::Tcp6 { id } => {
            if events & POLLIN != 0 && crate::net6::tcp_pending(*id) {
                revents |= POLLIN;
            }
            if events & POLLOUT != 0 {
                revents |= POLLOUT;
            }
        }
        Fd::Nl { id } => {
            if events & POLLIN != 0 && crate::netlink::pending(*id) {
                revents |= POLLIN;
            }
            if events & POLLOUT != 0 && crate::netlink::writable(*id) {
                revents |= POLLOUT;
            }
        }
        Fd::Epoll { id } => {
            if depth >= 2 || events & POLLIN == 0 {
                return 0;
            }
            let watched: Vec<(u64, i16)> = with_epolls(|tab| {
                let Some(set) = tab.get(*id).and_then(|s| s.as_ref()) else {
                    return Vec::new();
                };
                set.items
                    .iter()
                    .flatten()
                    .map(|it| (it.fd, (it.events & 5) as i16))
                    .collect()
            });
            for (wfd, want) in watched {
                if wfd == fd {
                    continue;
                }
                if ready_locked(fds, wfd, want, depth + 1) != 0 {
                    return POLLIN;
                }
            }
        }
    }
    revents
}

// ---- epoll ----
//
// Level-triggered по умолчанию; `EPOLLET` — edge: доставляется фронт
// «не готово → готово» по снимку прошлой готовности. Интерес — номер fd
// в таблице задачи, не описание файла: close этого номера снимает интерес,
// даже если остался dup. Больше 64 наборов или 128 интересов — ENOMEM.
// Таймаут — миллисекунды, как int у Linux, включая -1. `epoll_pwait`
// ставит временную маску сигналов на время ожидания. poll/select по
// самому epoll-fd видят POLLIN, когда готов хотя бы один интерес.

const EPOLL_MAX_SETS: usize = 64;
const EPOLL_MAX_ITEMS: usize = 128;
const EPOLLIN: u32 = 1;
const EPOLLET: u32 = 0x8000_0000;
const EPOLLOUT: u32 = 4;
const EPOLL_CLOEXEC: u64 = 0x80000;

#[derive(Clone, Copy)]
struct EpInterest {
    fd: u64,
    events: u32,
    data: u64,
}

struct EpollSet {
    refs: usize,
    items: [Option<EpInterest>; EPOLL_MAX_ITEMS],
    /// Последняя наблюдавшаяся готовность по слоту: для EPOLLET доставляем
    /// только фронт 0 → готово.
    last: [u32; EPOLL_MAX_ITEMS],
    /// `O_NONBLOCK` описания. `epoll_wait` его не смотрит.
    nonblock: bool,
    /// `flock` этого набора. `dup` делит набор, поэтому и блокировку.
    flock: u8,
}

static EPOLLS: Mutex<Vec<Option<EpollSet>>> = Mutex::new(Vec::new());

fn with_epolls<R>(f: impl FnOnce(&mut Vec<Option<EpollSet>>) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut EPOLLS.lock()))
}

fn arg_fd(raw: u64) -> Result<u64, u64> {
    let fd = raw as i32;
    if fd < 0 {
        Err(EBADF)
    } else {
        Ok(fd as u64)
    }
}

fn epoll_alloc() -> Result<usize, u64> {
    with_epolls(|tab| {
        if tab.iter().filter(|s| s.is_some()).count() >= EPOLL_MAX_SETS {
            return Err(ENOMEM);
        }
        let set = EpollSet {
            refs: 1,
            items: [None; EPOLL_MAX_ITEMS],
            last: [0; EPOLL_MAX_ITEMS],
            nonblock: false,
            flock: 0,
        };
        if let Some(i) = tab.iter().position(|s| s.is_none()) {
            tab[i] = Some(set);
            Ok(i)
        } else {
            tab.push(Some(set));
            Ok(tab.len() - 1)
        }
    })
}

fn epoll_addref(id: usize) {
    with_epolls(|tab| {
        if let Some(Some(set)) = tab.get_mut(id) {
            set.refs += 1;
        }
    });
}

fn epoll_decref(id: usize) {
    with_epolls(|tab| {
        if let Some(set) = tab.get_mut(id).and_then(|s| s.as_mut()) {
            set.refs = set.refs.saturating_sub(1);
            if set.refs == 0 {
                tab[id] = None;
            }
        }
    });
}

/// Снимает ссылку на набор и все интересы, смотревшие на номер `fd_num`.
fn epoll_on_close(ep_id: Option<usize>, fd_num: u64) {
    with_epolls(|tab| {
        if let Some(id) = ep_id {
            if let Some(set) = tab.get_mut(id).and_then(|s| s.as_mut()) {
                set.refs = set.refs.saturating_sub(1);
                if set.refs == 0 {
                    tab[id] = None;
                }
            }
        }
        for set in tab.iter_mut().flatten() {
            for it in set.items.iter_mut() {
                if it.is_some_and(|x| x.fd == fd_num) {
                    *it = None;
                }
            }
        }
    });
}

fn sys_epoll_create(flags: u64) -> u64 {
    if flags & !EPOLL_CLOEXEC != 0 {
        return EINVAL;
    }
    let id = match epoll_alloc() {
        Ok(id) => id,
        Err(e) => return e,
    };
    let mut slot = Some(Fd::Epoll { id });
    let cloexec = flags & EPOLL_CLOEXEC != 0;
    match with_current_fds(|fds| alloc_fd(&mut slot, fds, cloexec)) {
        Ok(fd) if slot.is_none() => fd,
        Ok(err) => {
            epoll_decref(id);
            err
        }
        Err(e) => {
            epoll_decref(id);
            e
        }
    }
}

fn sys_epoll_ctl(epfd: u64, op: u64, fd: u64, event: u64) -> u64 {
    const ADD: u64 = 1;
    const DEL: u64 = 2;
    const MOD: u64 = 3;
    let epfd = match arg_fd(epfd) {
        Ok(fd) => fd,
        Err(e) => return e,
    };
    let fd = match arg_fd(fd) {
        Ok(fd) => fd,
        Err(e) => return e,
    };
    if epfd == fd || (op != ADD && op != DEL && op != MOD) {
        return EINVAL;
    }
    let id = match with_current_fds(|fds| {
        let ep = match fds.get(epfd as usize).and_then(|x| x.as_ref()) {
            Some(Fd::Epoll { id }) => *id,
            Some(_) => return Err(EINVAL),
            None => return Err(EBADF),
        };
        if fds.get(fd as usize).and_then(|x| x.as_ref()).is_none() {
            return Err(EBADF);
        }
        Ok(ep)
    }) {
        Ok(Ok(id)) => id,
        Ok(Err(e)) | Err(e) => return e,
    };
    let interest = if op == DEL {
        None
    } else {
        if event == 0 {
            return EFAULT;
        }
        let mut raw = [0u8; 12];
        if !u_read(event, &mut raw) {
            return EFAULT;
        }
        Some(EpInterest {
            fd,
            events: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            data: u64::from_le_bytes(raw[4..12].try_into().unwrap()),
        })
    };
    with_epolls(|tab| {
        let Some(set) = tab.get_mut(id).and_then(|s| s.as_mut()) else {
            return EBADF;
        };
        let slot = set
            .items
            .iter()
            .position(|it| it.is_some_and(|x| x.fd == fd));
        match op {
            ADD => {
                if slot.is_some() {
                    return EEXIST;
                }
                let Some(free) = set.items.iter().position(|it| it.is_none()) else {
                    return ENOMEM;
                };
                set.items[free] = interest;
                // ET считает регистрацию фронтом: сбрасываем прошлое
                // состояние, чтобы готовый fd дал событие.
                set.last[free] = 0;
                0
            }
            DEL => {
                let Some(i) = slot else { return ENOENT };
                set.items[i] = None;
                0
            }
            MOD => {
                let Some(i) = slot else { return ENOENT };
                set.items[i] = interest;
                set.last[i] = 0;
                0
            }
            _ => EINVAL,
        }
    })
}

fn sys_epoll_wait(epfd: u64, events_ptr: u64, maxevents: u64, timeout: u64) -> u64 {
    epoll_wait_core(epfd, events_ptr, maxevents, timeout)
}

/// `epoll_pwait`: ждёт с временной маской сигналов (SIGKILL/SIGSTOP
/// разблокируемы, как в Linux: маска просто срезает биты).
fn sys_epoll_pwait(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout: u64,
    sigmask: u64,
    sigsz: u64,
) -> u64 {
    if sigsz != 8 {
        return EINVAL;
    }
    let mut saved = None;
    if sigmask != 0 {
        let mut raw = [0u8; 8];
        if !u_read(sigmask, &mut raw) {
            return EFAULT;
        }
        // bit(sig) = 1 << (sig-1): SIGKILL 9, SIGSTOP 19.
        let mask = u64::from_le_bytes(raw) & !((1 << 8) | (1 << 18));
        saved = task::with_current_task(|t| {
            let old = t.signals.blocked_mask();
            t.signals.set_blocked_mask(mask);
            old
        });
    }
    let rc = epoll_wait_core(epfd, events_ptr, maxevents, timeout);
    if let Some(old) = saved {
        task::with_current_task(|t| t.signals.set_blocked_mask(old));
    }
    rc
}

fn epoll_wait_core(epfd: u64, events_ptr: u64, maxevents: u64, timeout: u64) -> u64 {
    let epfd = match arg_fd(epfd) {
        Ok(fd) => fd,
        Err(e) => return e,
    };
    let max = maxevents as i32;
    if max < 1 || max > EPOLL_MAX_ITEMS as i32 {
        return EINVAL;
    }
    let max = max as usize;
    // Таймаут — int в младших 32 битах: userspace кладёт -1 через mov r10d.
    // O_NONBLOCK описания сюда не входит: срок задаёт этот аргумент.
    let t = timeout as i32;
    if t < -1 {
        return EINVAL;
    }
    let deadline = if t > 0 {
        Some(crate::interrupts::uptime_ms().saturating_add(t as u64))
    } else {
        None
    };
    loop {
        let id = match with_current_fds(|fds| match fds.get(epfd as usize).and_then(|x| x.as_ref()) {
            Some(Fd::Epoll { id }) => Ok(*id),
            Some(_) => Err(EINVAL),
            None => Err(EBADF),
        }) {
            Ok(Ok(id)) => id,
            Ok(Err(e)) | Err(e) => return e,
        };
        let snap = with_epolls(|tab| {
            tab.get(id)
                .and_then(|s| s.as_ref())
                .map(|set| (set.items, set.last))
        });
        let Some((items, mut last)) = snap else {
            return EBADF;
        };
        let mut n = 0usize;
        let mut evs = [0u32; EPOLL_MAX_ITEMS];
        let mut data = [0u64; EPOLL_MAX_ITEMS];
        for (i, it) in items.iter().enumerate() {
            let Some(it) = it else {
                continue;
            };
            let want = (it.events & (EPOLLIN | EPOLLOUT)) as i16;
            let re = poll_ready(it.fd, want);
            let mut got = 0u32;
            if re & 1 != 0 {
                got |= EPOLLIN;
            }
            if re & 4 != 0 {
                got |= EPOLLOUT;
            }
            // Состояние обновляем всегда; EPOLLET доставляет только фронт
            // «не готово → готово».
            let edge = got != last[i];
            last[i] = got;
            if got != 0 && (it.events & EPOLLET == 0 || edge) {
                evs[n] = got;
                data[n] = it.data;
                n += 1;
                if n == max {
                    break;
                }
            }
        }
        with_epolls(|tab| {
            if let Some(set) = tab.get_mut(id).and_then(|s| s.as_mut()) {
                set.last = last;
            }
        });
        let expired = match deadline {
            Some(d) => crate::interrupts::uptime_ms() >= d,
            None => false,
        };
        if n > 0 || t == 0 || expired {
            if n == 0 {
                return 0;
            }
            if events_ptr == 0 {
                return EFAULT;
            }
            for i in 0..n {
                let mut raw = [0u8; 12];
                raw[0..4].copy_from_slice(&evs[i].to_le_bytes());
                raw[4..12].copy_from_slice(&data[i].to_le_bytes());
                if !u_write(events_ptr + (i as u64) * 12, &raw) {
                    return if i == 0 { EFAULT } else { i as u64 };
                }
            }
            return n as u64;
        }
        if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
            return EINTR;
        }
        x86_64::instructions::hlt();
    }
}

fn sys_select(nfds: u64, readfds: u64, _writefds: u64, _exceptfds: u64, timeout: u64) -> u64 {
    // Минимальный select: readfds-консоль, блокирующий.
    let deadline = if timeout > 0 {
        Some(crate::interrupts::uptime_ms() + timeout)
    } else {
        None
    };
    loop {
        let mut ready = 0u64;
        for fd in 0..nfds.min(1024) {
            if readfds != 0 {
                let mut byte = [0u8; 1];
                if !u_read(readfds + fd / 8, &mut byte) {
                    return EFAULT;
                }
                let bit = (byte[0] >> (fd % 8)) & 1;
                if bit == 1 {
                    let r = poll_ready(fd, 1);
                    if r & 1 != 0 {
                        ready += 1;
                    } else {
                        byte[0] &= !(1 << (fd % 8));
                        if !u_write(readfds + fd / 8, &byte) {
                            return EFAULT;
                        }
                    }
                }
            }
        }
        if ready > 0 {
            return ready;
        }
        match deadline {
            Some(d) if crate::interrupts::uptime_ms() >= d => return 0,
            _ => {
                if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
                    return EINTR;
                }
                x86_64::instructions::hlt();
            }
        }
    }
}

fn sys_reboot(magic1: u64, magic2: u64, cmd: u64) -> u64 {
    const MAGIC1: u64 = 0xfee1dead;
    const MAGIC2: u64 = 672274793;
    const RESTART: u64 = 0x01234567;
    const HALT: u64 = 0xCDEF0123;
    const POWER_OFF: u64 = 0x4321FEDC;
    const RESTART2: u64 = 0xA1B2C3D4;
    if magic1 != MAGIC1 || magic2 != MAGIC2 {
        return EINVAL;
    }
    crate::ext2::sync();
    crate::serial_println!("[reboot] cmd {:#x}", cmd);
    unsafe {
        match cmd {
            POWER_OFF => {
                let mut port = x86_64::instructions::port::Port::<u16>::new(0x604);
                port.write(0x2000);
            }
            HALT => {
                loop {
                    x86_64::instructions::hlt();
                }
            }
            RESTART | RESTART2 => {
                let mut status = x86_64::instructions::port::Port::<u8>::new(0x64);
                for _ in 0..100_000 {
                    if status.read() & 0x02 == 0 {
                        break;
                    }
                }
                status.write(0xFE);
            }
            _ => return EINVAL,
        }
    }
    loop {
        x86_64::instructions::hlt();
    }
}

fn sys_uname(buf: u64) -> u64 {
    if buf == 0 {
        return EFAULT;
    }
    let fields = ["rudra", "rudra", "1.0.1", "#1 rudra 1.0.1", "x86_64", "(none)"];
    let mut raw = [0u8; 6 * 65];
    for (i, f) in fields.iter().enumerate() {
        let start = i * 65;
        raw[start..start + f.len()].copy_from_slice(f.as_bytes());
    }
    if !u_write(buf, &raw) {
        return EFAULT;
    }
    0
}

fn sys_wait4(pid: u64, status: u64, options: u64) -> u64 {
    let me = task::current_tid();
    let wnohang = options & 1 != 0;
    loop {
        let want = if pid == u64::MAX { 0 } else { pid };
        if let Some((tid, code, term)) = task::reap_child(me, want) {
            if status != 0 {
                // Сигнал — младшие 7 бит (WIFSIGNALED). Иначе W_EXITCODE.
                let word = if term != 0 {
                    u32::from(term)
                } else {
                    ((code as u32) << 8) & 0xFF00
                };
                if !u_write(status, &word.to_le_bytes()) {
                    return EFAULT;
                }
            }
            return tid;
        }
        if !task::has_children(me) {
            return ECHILD;
        }
        if wnohang {
            return 0;
        }
        // Зомби забираем выше. Пойманный сигнал без зомби — EINTR.
        // SIGCHLD по умолчанию сюда не попадает: он не interrupts().
        if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
            return EINTR;
        }
        x86_64::instructions::hlt();
    }
}

const ECHILD: u64 = (-(10i64)) as u64;

/// ioctl: для консоли — TCGETS (псевдо-termios) и TIOCGWINSZ; остальное 0.
fn sys_ioctl(fd: u64, request: u64, arg: u64) -> u64 {
    const TCGETS: u64 = 0x5401;
    const TCSETS: u64 = 0x5402;
    const TCSETSW: u64 = 0x5403;
    const TCSETSF: u64 = 0x5404;
    const TIOCGWINSZ: u64 = 0x5413;

    let is_console = with_fd(fd, |f| matches!(f, Fd::Console { .. }))
        .unwrap_or(false);
    if !is_console {
        return ENOTTY;
    }
    match request {
        TCGETS => {
            if arg == 0 {
                return EFAULT;
            }
            // struct termios (36 байт в kernel ABI): iflag/oflag/cflag/lflag +
            // line + cc[32]. Канонический режим + эхо, как у нормального tty.
            let mut raw = [0u8; 36];
            raw[0..4].copy_from_slice(&0x500u32.to_le_bytes());
            raw[4..8].copy_from_slice(&0x5u32.to_le_bytes());
            raw[8..12].copy_from_slice(&0xBFu32.to_le_bytes());
            raw[12..16].copy_from_slice(&0x8A3Bu32.to_le_bytes());
            if !u_write(arg, &raw) {
                return EFAULT;
            }
            0
        }
        TCSETS | TCSETSW | TCSETSF => 0, // принимаем, игнорируем (raw-mode no-op)
        TIOCGWINSZ => {
            if arg == 0 {
                return EFAULT;
            }
            // winsize: rows, cols, xpixels, ypixels (u16 x4).
            let vals = [61u16, 160u16, 1280u16, 800u16];
            let mut raw = [0u8; 8];
            for (i, v) in vals.iter().enumerate() {
                raw[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
            }
            if !u_write(arg, &raw) {
                return EFAULT;
            }
            0
        }
        _ => 0, // неизвестный ioctl консоли: мягкий успех
    }
}

fn sys_futex(uaddr: u64, op: u64, val: u64, val2: u64, uaddr2: u64, val3: u64) -> u64 {
    const FUTEX_WAIT: u64 = 0;
    const FUTEX_WAKE: u64 = 1;
    const FUTEX_REQUEUE: u64 = 3;
    const FUTEX_CMP_REQUEUE: u64 = 4;
    match op & 0x7f {
        FUTEX_WAIT => futex_wait(uaddr, val as u32),
        FUTEX_WAKE => futex_wake(uaddr, val as u32),
        // Разбудить val ждущих на uaddr, остальных (до val2) переставить на
        // uaddr2. У CMP_REQUEUE val3 — ожидаемое слово: не сошлось — EAGAIN.
        FUTEX_REQUEUE => futex_requeue(uaddr, val as u32, val2 as u32, uaddr2),
        FUTEX_CMP_REQUEUE => futex_cmp_requeue(uaddr, val as u32, val2 as u32, uaddr2, val3 as u32),
        _ => ENOSYS,
    }
}

struct FutexWait {
    addr: u64,
    val: u32,
    /// Проверять слово по адресу перед блокировкой. У переставленных
    /// (CMP_REQUEUE) — false: они спят на новом адресе до явного WAKE.
    check: bool,
    woke: bool,
}

const FUTEX_SLOTS: usize = 32;
static FUTEX_WAITERS: Mutex<[Option<FutexWait>; FUTEX_SLOTS]> = Mutex::new([
    None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
    None, None, None, None, None, None, None, None, None, None, None, None, None, None, None, None,
]);

fn with_futex<R>(f: impl FnOnce(&mut [Option<FutexWait>; FUTEX_SLOTS]) -> R) -> R {
    x86_64::instructions::interrupts::without_interrupts(|| f(&mut FUTEX_WAITERS.lock()))
}

fn futex_word(addr: u64) -> Result<u32, u64> {
    if addr == 0 || addr % 4 != 0 {
        return Err(EINVAL);
    }
    let mut raw = [0u8; 4];
    if !u_read(addr, &mut raw) {
        return Err(EFAULT);
    }
    Ok(u32::from_le_bytes(raw))
}

fn futex_wait(addr: u64, val: u32) -> u64 {
    let slot = with_futex(|waiters| {
        let cur = futex_word(addr)?;
        if cur != val {
            return Err(EAGAIN);
        }
        let idx = waiters.iter().position(|w| w.is_none());
        let Some(idx) = idx else {
            return Err(ENOMEM);
        };
        waiters[idx] = Some(FutexWait { addr, val, check: true, woke: false });
        Ok(idx)
    });
    let idx = match slot {
        Ok(i) => i,
        Err(e) => return e,
    };
    loop {
        let done = with_futex(|waiters| {
            let Some(w) = waiters[idx].as_mut() else {
                return Some(0);
            };
            if w.woke {
                waiters[idx] = None;
                return Some(0);
            }
            if !w.check {
                // Переставлен CMP_REQUEUE: блокируемся до явного WAKE.
                return None;
            }
            match futex_word(w.addr) {
                Ok(cur) if cur != w.val => {
                    waiters[idx] = None;
                    Some(EAGAIN)
                }
                Ok(_) => None,
                Err(e) => {
                    waiters[idx] = None;
                    Some(e)
                }
            }
        });
        if let Some(rc) = done {
            return rc;
        }
        if crate::signal::pending_interrupts() && !crate::signal::keep_waiting() {
            with_futex(|waiters| {
                waiters[idx] = None;
            });
            return EINTR;
        }
        x86_64::instructions::hlt();
    }
}

/// Разбудить до `n` ждущих на `addr`. Считает, скольких пометили.
pub fn futex_wake(addr: u64, n: u32) -> u64 {
    if n == 0 || addr == 0 {
        return 0;
    }
    with_futex(|waiters| {
        let mut woke = 0u32;
        for slot in waiters.iter_mut().flatten() {
            if slot.addr == addr && !slot.woke {
                slot.woke = true;
                woke += 1;
                if woke == n {
                    break;
                }
            }
        }
        u64::from(woke)
    })
}

/// FUTEX_REQUEUE (op 3) — как CMP_REQUEUE, но без сравнения слова.
fn futex_requeue(addr: u64, nr_wake: u32, nr_requeue: u32, addr2: u64) -> u64 {
    futex_requeue_common(addr, nr_wake, nr_requeue, addr2, None)
}

/// FUTEX_CMP_REQUEUE (op 4): слово по `addr` должно быть `val3`. Разбудить до
/// `nr_wake` ждущих на `addr`, до `nr_requeue` остальных переставить на
/// `addr2` (они просыпаются от FUTEX_WAKE на новом адресе). Возвращает
/// woken + requeued.
fn futex_cmp_requeue(addr: u64, nr_wake: u32, nr_requeue: u32, addr2: u64, val3: u32) -> u64 {
    futex_requeue_common(addr, nr_wake, nr_requeue, addr2, Some(val3))
}

fn futex_requeue_common(
    addr: u64,
    nr_wake: u32,
    nr_requeue: u32,
    addr2: u64,
    cmp: Option<u32>,
) -> u64 {
    if addr == 0 || addr % 4 != 0 || addr2 == 0 || addr2 % 4 != 0 {
        return EINVAL;
    }
    if let Some(val3) = cmp {
        let cur = match futex_word(addr) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if cur != val3 {
            return EAGAIN;
        }
    }
    with_futex(|waiters| {
        let mut moved = 0u32;
        for slot in waiters.iter_mut().flatten() {
            if slot.addr != addr || slot.woke {
                continue;
            }
            if moved < nr_wake {
                slot.woke = true;
                moved += 1;
            } else if moved - nr_wake < nr_requeue {
                slot.addr = addr2;
                slot.check = false;
                moved += 1;
            } else {
                break;
            }
        }
        u64::from(moved)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test_case]
    fn cloexec_bit_follows_the_fd_not_the_dup() {
        crate::serial_print!("test cloexec_bit_follows_the_fd_not_the_dup... ");
        let mut fds = Fds::new(alloc::vec![
            Some(Fd::console(false)),
            Some(Fd::console(true)),
            Some(Fd::console(true)),
        ]);
        assert!(!fds.is_cloexec(0));
        fds.set_cloexec(1, true);
        assert!(fds.is_cloexec(1));
        assert_eq!(fds.cloexec_bits(), 1u64 << 1);

        let mut slot = Some(Fd::console(false));
        let n = alloc_fd(&mut slot, &mut fds, true);
        assert_eq!(n, 3);
        assert!(slot.is_none());
        assert!(fds.is_cloexec(3));

        // fork копирует биты. Консоль ссылок не считает.
        let child = fds.clone_for_fork();
        assert!(child.is_cloexec(1));
        assert!(child.is_cloexec(3));
        assert!(!child.is_cloexec(0));

        // Повторная выдача дырки берёт флаг этого вызова, не старый бит.
        fds[3] = None;
        fds.set_cloexec(3, true);
        let mut slot = Some(Fd::console(true));
        let again = alloc_fd(&mut slot, &mut fds, false);
        assert_eq!(again, 3);
        assert!(!fds.is_cloexec(3));

        // F_DUPFD_CLOEXEC занимает наименьший номер не ниже запрошенного.
        let mut slot = Some(Fd::console(false));
        let high = dup_at_least(&mut fds, &mut slot, 5, true);
        assert_eq!(high, 5);
        assert!(fds.is_cloexec(5));
        assert!(fds[4].is_none());
        assert!(!fds.is_cloexec(4));

        let mut slot = Some(Fd::console(false));
        assert_eq!(dup_at_least(&mut fds, &mut slot, 64, true), EMFILE);
        assert!(slot.is_some());

        // exec закрывает ровно помеченные номера.
        let bits = fds.cloexec_bits();
        let mut marked = [false; 64];
        for i in 0..64 {
            if bits & (1u64 << i) != 0 {
                marked[i] = true;
            }
        }
        assert!(marked[1]);
        assert!(marked[5]);
        assert!(!marked[0]);
        assert!(!marked[2]);
        assert!(!marked[3]);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn dup3_sets_cloexec_and_rejects_before_the_fd() {
        crate::serial_print!("test dup3_sets_cloexec_and_rejects_before_the_fd... ");
        // Чужой бит и old == new — EINVAL до поиска fd. Раннер — не задача.
        assert_eq!(sys_dup3(0, 1, 1), EINVAL);
        assert_eq!(sys_dup3(0, 1, 0x800), EINVAL);
        assert_eq!(sys_dup3(0, 0, 0), EINVAL);
        assert_eq!(sys_dup3(4, 4, 0x80000), EINVAL);
        assert_eq!(sys_dup3(99, 64, 1), EINVAL);
        assert_eq!(sys_dup3(99, 64, 0), EMFILE);
        assert_eq!(sys_dup3(99, 64, 0x80000), EMFILE);
        // Верные флаги доходят до таблицы. Без задачи это EPERM.
        assert_eq!(sys_dup3(0, 1, 0), EPERM);
        assert_eq!(sys_dup3(0, 1, 0x80000), EPERM);

        let mut fds = Fds::new(alloc::vec![
            Some(Fd::console(false)),
            Some(Fd::console(true)),
        ]);
        fds.set_cloexec(0, true);
        fds.set_cloexec(1, true);
        let prev = place_dup(&mut fds, 1, Fd::console(false), true);
        assert!(matches!(prev, Some(Fd::Console { writable: true, .. })));
        assert!(fds.is_cloexec(0));
        assert!(fds.is_cloexec(1));
        // Флаги 0 сбрасывают бит нового номера. Бит источника остаётся.
        let prev = place_dup(&mut fds, 1, Fd::console(false), false);
        assert!(prev.is_some());
        assert!(fds.is_cloexec(0));
        assert!(!fds.is_cloexec(1));
        let prev = place_dup(&mut fds, 3, Fd::console(true), true);
        assert!(prev.is_none());
        assert!(fds[2].is_none());
        assert!(!fds.is_cloexec(2));
        assert!(fds.is_cloexec(3));

        // Вытесненный конец канала закрывается так же, как close.
        let id = {
            let mut pipes = PIPES.lock();
            pipes.push(Some(PipeChan {
                ring: Box::new([0u8; PIPE_CAP]),
                head: 0,
                len: 0,
                readers: 1,
                writers: 1,
                read_nb: false,
                write_nb: false,
                read_flock: 0,
                write_flock: 0,
            }));
            pipes.len() - 1
        };
        let prev = place_dup(&mut fds, 1, Fd::Pipe { id, writable: false }, false);
        assert!(matches!(prev, Some(Fd::Console { .. })));
        let prev = place_dup(&mut fds, 1, Fd::console(false), false).expect("pipe");
        assert_eq!(finish_close(prev, 63, 0), 0);
        {
            let pipes = PIPES.lock();
            let p = pipes[id].as_ref().expect("chan");
            assert_eq!(p.readers, 0);
            assert_eq!(p.writers, 1);
        }
        assert_eq!(finish_close(Fd::Pipe { id, writable: true }, 63, 0), 0);
        assert!(PIPES.lock()[id].is_none());
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn accept4_rejects_unknown_flags_before_the_fd() {
        crate::serial_print!("test accept4_rejects_unknown_flags_before_the_fd... ");
        // Чужой бит — EINVAL до поиска fd. Раннер — не задача.
        assert_eq!(sys_accept(0, 0, 0, 1), EINVAL);
        assert_eq!(sys_accept(0, 0, 0, 0x800 | 0x80000 | 1), EINVAL);
        // Верные флаги доходят до таблицы. Без задачи это EPERM, не разбор fd.
        assert_eq!(sys_accept(0, 0, 0, 0), EPERM);
        assert_eq!(sys_accept(0, 0, 0, 0x800), EPERM);
        assert_eq!(sys_accept(0, 0, 0, 0x80000), EPERM);
        assert_eq!(sys_accept(0, 0, 0, 0x800 | 0x80000), EPERM);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn fsync_writes_the_dirty_image_and_rejects_a_pipe() {
        crate::serial_print!("test fsync_writes_the_dirty_image_and_rejects_a_pipe... ");
        // Раннер — не задача: номер не разбирается.
        assert_eq!(sys_fsync(0), EPERM);
        assert_eq!(sys_fsync(4), EPERM);

        assert_eq!(fsync_of(&Fd::Pipe { id: 0, writable: true }), EINVAL);
        assert_eq!(fsync_of(&Fd::console(true)), EINVAL);
        assert_eq!(fsync_of(&Fd::Udp { id: 0 }), EINVAL);
        assert_eq!(fsync_of(&Fd::Epoll { id: 0 }), EINVAL);
        assert_eq!(
            fsync_of(&Fd::Dir {
                prefix: "/".into(),
                idx: 0,
                nonblock: false,
                ofd: fresh_ofd(),
            }),
            0
        );
        let clean = Fd::File {
            name: "/fsync-clean.txt".into(),
            offset: 0,
            accmode: 0,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: None,
            ofd: fresh_ofd(),
        };
        assert_eq!(fsync_of(&clean), 0);

        assert!(crate::fs::write_path(b"/fsync-proof.txt", b"old") > 0);
        let dirty = Fd::File {
            name: "/fsync-proof.txt".into(),
            offset: 3,
            accmode: 1,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: Some(alloc::vec![b'n', b'e', b'w', b'-', b'b', b'y', b't', b'e', b's']),
            ofd: fresh_ofd(),
        };
        assert_eq!(fsync_of(&dirty), 0);
        match &dirty {
            Fd::File { dirty: Some(data), .. } => assert_eq!(data.as_slice(), b"new-bytes"),
            _ => panic!("dirty kept"),
        }
        let mut buf = [0u8; 16];
        let n = crate::fs::read_path(b"/fsync-proof.txt", &mut buf) as usize;
        assert_eq!(&buf[..n], b"new-bytes");
        assert!(crate::fs::delete_path(b"/fsync-proof.txt"));
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn truncate_sets_size_and_resizes_the_dirty_image() {
        crate::serial_print!("test truncate_sets_size_and_resizes_the_dirty_image... ");
        assert_eq!(sys_ftruncate(3, 1u64 << 63), EINVAL);
        assert_eq!(sys_truncate(1, 1u64 << 63), EINVAL);
        assert_eq!(sys_ftruncate(3, 4), EPERM);

        let rdonly = Fd::File {
            name: "/tr-ro".into(),
            offset: 0,
            accmode: 0,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: None,
            ofd: fresh_ofd(),
        };
        assert_eq!(ftruncate_target(&rdonly), Err(EINVAL));
        assert_eq!(
            ftruncate_target(&Fd::Pipe { id: 0, writable: true }),
            Err(EINVAL)
        );
        assert_eq!(
            ftruncate_target(&Fd::Dir {
                prefix: "/".into(),
                idx: 0,
                nonblock: false,
                ofd: fresh_ofd(),
            }),
            Err(EINVAL)
        );
        assert_eq!(ftruncate_target(&Fd::console(true)), Err(EINVAL));
        assert_eq!(ftruncate_target(&Fd::Udp { id: 0 }), Err(EINVAL));
        assert_eq!(ftruncate_target(&Fd::Epoll { id: 0 }), Err(EINVAL));

        assert!(crate::fs::write_path(b"/tr-dirty", b"abcdef") > 0);
        assert!(crate::fs::mkdir("/tr-ddir").is_ok());
        assert_eq!(commit_truncate("/tr-ddir", 1), EISDIR);
        assert_eq!(commit_truncate("/tr-nope", 1), ENOENT);
        assert!(crate::fs::rmdir("/tr-ddir").is_ok());

        let mut fds = Fds::new(alloc::vec![Some(Fd::File {
            name: "/tr-dirty".into(),
            offset: 9,
            accmode: 1,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: Some(alloc::vec![
                b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H',
            ]),
            ofd: fresh_ofd(),
        })]);
        assert_eq!(commit_truncate("/tr-dirty", 3), 0);
        resize_dirty_in(&mut fds, "/tr-dirty", 3);
        match &fds[0] {
            Some(Fd::File {
                offset,
                dirty: Some(data),
                ..
            }) => {
                assert_eq!(data.as_slice(), b"ABC");
                assert_eq!(*offset, 9);
            }
            _ => panic!("dirty"),
        }
        let closed = fds[0].take().unwrap();
        assert_eq!(finish_close(closed, 0, 0), 0);
        let mut buf = [0u8; 8];
        let n = crate::fs::read_path(b"/tr-dirty", &mut buf) as usize;
        assert_eq!(&buf[..n], b"ABC");
        assert_eq!(commit_truncate("/tr-dirty", 5), 0);
        let n = crate::fs::read_path(b"/tr-dirty", &mut buf) as usize;
        assert_eq!(n, 5);
        assert_eq!(&buf[..n], b"ABC\0\0");
        assert!(crate::fs::delete_path(b"/tr-dirty"));
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn fallocate_extends_and_punches_a_dirty_image() {
        crate::serial_print!("test fallocate_extends_and_punches_a_dirty_image... ");
        assert_eq!(sys_fallocate(0, 0, 0, 0), EINVAL);
        assert_eq!(sys_fallocate(0, 0, (-1i64) as u64, 1), EINVAL);
        assert_eq!(sys_fallocate(0, 0, 0, 1), EPERM);
        assert_eq!(sys_fallocate(0, u64::MAX, 0, 1), EPERM);

        assert!(crate::fs::write_path(b"/fa-dirty", b"abcdef") > 0);
        let (
            ro,
            dir_small,
            dir_huge,
            missing,
            bad_mode,
            punch_bare,
            overflow,
            too_big,
            size_after_bad,
            within,
            size_within,
            dirty_within,
            keep,
            size_keep,
            keep_past,
            size_keep_past,
            dirty_keep_past,
            grew,
            size_grew,
            dirty_grew,
            punch,
            size_punch,
            dirty_punch,
            off,
            past,
            closed,
            stored,
            deleted,
        ) = {
            let mut fds = Fds::new(alloc::vec![
                Some(Fd::File {
                    name: "/fa-dirty".into(),
                    offset: 0,
                    accmode: 0,
                    append: false,
                    sync: 0,
                    nonblock: false,
                    dirty: None,
                    ofd: fresh_ofd(),
                }),
                Some(Fd::Dir {
                    prefix: "/fa-dir".into(),
                    idx: 0,
                    nonblock: false,
                    ofd: fresh_ofd(),
                }),
                Some(Fd::File {
                    name: "/fa-dirty".into(),
                    offset: 9,
                    accmode: 1,
                    append: true,
                    sync: 0,
                    nonblock: false,
                    dirty: Some(alloc::vec![
                        b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H',
                    ]),
                    ofd: fresh_ofd(),
                }),
            ]);
            let call = |fds: &mut Fds, fd, mode, at, n| {
                fallocate_fds(&mut [fds], 0, fd, mode, at, n)
            };
            let ro = call(&mut fds, 0, 0, 0, 1);
            let dir_small = call(&mut fds, 1, 0, 0, 1);
            let dir_huge = call(&mut fds, 1, 0, 0, (1 << 20) + 1);
            let missing = call(&mut fds, 3, 99, 0, 1);
            let bad_mode = call(&mut fds, 2, 99, 0, 1);
            let punch_bare = call(&mut fds, 2, FALLOC_FL_PUNCH_HOLE, 0, 1);
            let overflow = call(&mut fds, 2, 0, i64::MAX, 1);
            let too_big = call(&mut fds, 2, 0, 0, (1 << 20) + 1);
            let size_after_bad = crate::fs::size_of("/fa-dirty");
            let within = call(&mut fds, 2, 0, 0, 2);
            let size_within = crate::fs::size_of("/fa-dirty");
            let dirty_within = match &fds[2] {
                Some(Fd::File { dirty: Some(d), .. }) => d.len(),
                _ => 0,
            };
            let keep = call(&mut fds, 2, FALLOC_FL_KEEP_SIZE, 0, 4);
            let size_keep = crate::fs::size_of("/fa-dirty");
            let keep_past = call(&mut fds, 2, FALLOC_FL_KEEP_SIZE, 6, 4);
            let size_keep_past = crate::fs::size_of("/fa-dirty");
            let dirty_keep_past = match &fds[2] {
                Some(Fd::File { dirty: Some(d), .. }) => d.clone(),
                _ => alloc::vec![],
            };
            let grew = call(&mut fds, 2, 0, 8, 2);
            let size_grew = crate::fs::size_of("/fa-dirty");
            let dirty_grew = match &fds[2] {
                Some(Fd::File { dirty: Some(d), .. }) => d.clone(),
                _ => alloc::vec![],
            };
            let punch = call(
                &mut fds,
                2,
                FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE,
                1,
                2,
            );
            let size_punch = crate::fs::size_of("/fa-dirty");
            let (off, dirty_punch) = match &fds[2] {
                Some(Fd::File {
                    offset,
                    dirty: Some(d),
                    ..
                }) => (*offset, d.clone()),
                _ => (0, alloc::vec![]),
            };
            let past = call(
                &mut fds,
                2,
                FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE,
                10,
                4,
            );
            let obj = fds[2].take().unwrap();
            let closed = finish_close(obj, 2, 0);
            let mut buf = [0u8; 16];
            let n = crate::fs::read_path(b"/fa-dirty", &mut buf) as usize;
            let stored = buf[..n].to_vec();
            drop(fds);
            let deleted = crate::fs::delete_path(b"/fa-dirty");
            (
                ro,
                dir_small,
                dir_huge,
                missing,
                bad_mode,
                punch_bare,
                overflow,
                too_big,
                size_after_bad,
                within,
                size_within,
                dirty_within,
                keep,
                size_keep,
                keep_past,
                size_keep_past,
                dirty_keep_past,
                grew,
                size_grew,
                dirty_grew,
                punch,
                size_punch,
                dirty_punch,
                off,
                past,
                closed,
                stored,
                deleted,
            )
        };
        assert_eq!(ro, EBADF);
        assert_eq!(dir_small, EISDIR);
        assert_eq!(dir_huge, EISDIR);
        assert_eq!(missing, EBADF);
        assert_eq!(bad_mode, EOPNOTSUPP);
        assert_eq!(punch_bare, EOPNOTSUPP);
        assert_eq!(overflow, EFBIG);
        assert_eq!(too_big, EFBIG);
        assert_eq!(size_after_bad, 6);
        assert_eq!(within, 0);
        assert_eq!(size_within, 6);
        assert_eq!(dirty_within, 8);
        assert_eq!(keep, 0);
        assert_eq!(size_keep, 6);
        assert_eq!(keep_past, EOPNOTSUPP);
        assert_eq!(size_keep_past, 6);
        assert_eq!(dirty_keep_past.as_slice(), b"ABCDEFGH");
        assert_eq!(grew, 0);
        assert_eq!(size_grew, 10);
        assert_eq!(dirty_grew.as_slice(), b"ABCDEFGH\0\0");
        assert_eq!(punch, 0);
        assert_eq!(size_punch, 10);
        assert_eq!(dirty_punch.as_slice(), b"A\0\0DEFGH\0\0");
        assert_eq!(off, 9);
        assert_eq!(past, 0);
        assert_eq!(closed, 0);
        assert_eq!(stored.as_slice(), b"A\0\0DEFGH\0\0");
        assert!(deleted);
        crate::serial_println!("[ok]");
    }

    fn push_test_pipe(read_nb: bool, write_nb: bool) -> usize {
        let mut pipes = PIPES.lock();
        pipes.push(Some(PipeChan {
            ring: Box::new([0u8; PIPE_CAP]),
            head: 0,
            len: 0,
            readers: 1,
            writers: 1,
            read_nb,
            write_nb,
            read_flock: 0,
            write_flock: 0,
        }));
        pipes.len() - 1
    }

    #[test_case]
    fn fallocate_rejects_a_pipe_socket_and_epoll() {
        crate::serial_print!("test fallocate_rejects_a_pipe_socket_and_epoll... ");
        let mut con = Fds::new(alloc::vec![Some(Fd::console(false))]);
        let con_rc = fallocate_fds(&mut [&mut con], 0, 0, 0, 0, 1);
        let con_mode = fallocate_fds(&mut [&mut con], 0, 0, 99, 0, 1);
        drop(con);
        let id = push_test_pipe(false, false);
        let mut ends = Fds::new(alloc::vec![Some(Fd::Pipe { id, writable: true })]);
        let pipe_rc = fallocate_fds(&mut [&mut ends], 0, 0, 0, 0, (1 << 20) + 1);
        let pipe_mode = fallocate_fds(&mut [&mut ends], 0, 0, 99, 0, 1);
        let obj = ends[0].take().unwrap();
        let closed = finish_close(obj, 0, 0);
        drop(ends);
        let uid = crate::net::udp_open(false);
        let udp_ok = uid.is_ok();
        let udp_rc = if let Ok(id) = uid {
            let mut sock = Fds::new(alloc::vec![Some(Fd::Udp { id })]);
            let rc = fallocate_fds(&mut [&mut sock], 0, 0, 0, 0, 1);
            let obj = sock[0].take().unwrap();
            let _ = finish_close(obj, 0, 0);
            rc
        } else {
            0
        };
        let eid = epoll_alloc();
        let ep_ok = eid.is_ok();
        let ep_rc = if let Ok(id) = eid {
            let mut ep = Fds::new(alloc::vec![Some(Fd::Epoll { id })]);
            let rc = fallocate_fds(&mut [&mut ep], 0, 0, 0, 0, 1);
            let obj = ep[0].take().unwrap();
            let _ = finish_close(obj, 0, 0);
            rc
        } else {
            0
        };
        assert_eq!(con_rc, ENODEV);
        assert_eq!(con_mode, EOPNOTSUPP);
        assert_eq!(pipe_rc, ESPIPE);
        assert_eq!(pipe_mode, EOPNOTSUPP);
        assert_eq!(closed, 0);
        assert!(udp_ok);
        assert_eq!(udp_rc, ENODEV);
        assert!(ep_ok);
        assert_eq!(ep_rc, ENODEV);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn fsetfl_stores_nonblock_and_a_pipe_returns_eagain() {
        crate::serial_print!("test fsetfl_stores_nonblock_and_a_pipe_returns_eagain... ");
        // Чужой бит — EINVAL до поиска fd. Раннер — не задача.
        assert_eq!(sys_fcntl(0, 4, 0x4000), EINVAL);
        assert_eq!(sys_fcntl(0, 4, 0x101000), EINVAL);
        assert_eq!(sys_fcntl(7, 4, 0x800 | 0x4000), EINVAL);
        assert_eq!(sys_pipe(1, 0x800 | 1), EINVAL);
        assert_eq!(sys_pipe(1, 0x1000), EINVAL);
        // Верная маска доходит до таблицы.
        assert_eq!(sys_fcntl(0, 4, 0), EPERM);
        assert_eq!(sys_fcntl(0, 4, 0x800), EPERM);
        assert_eq!(sys_fcntl(0, 4, 0x400), EPERM);
        assert_eq!(sys_fcntl(0, 4, 3 | 0x400 | 0x800), EPERM);
        // Незнакомая команда fcntl по-прежнему успех без действия.
        assert_eq!(sys_fcntl(0, 99, 0x800), 0);

        let mut file = Fd::File {
            name: "/unused".into(),
            offset: 0,
            accmode: 2,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: None,
            ofd: fresh_ofd(),
        };
        assert_eq!(fd_status_flags(&file), 2);
        assert!(matches!(apply_setfl(&mut file, true, true), FlFollow::Done));
        assert_eq!(fd_status_flags(&file), 2 | 0x400 | 0x800);
        assert!(matches!(apply_setfl(&mut file, false, false), FlFollow::Done));
        assert_eq!(fd_status_flags(&file), 2);

        let mut dir = Fd::Dir {
            prefix: "/".into(),
            idx: 0,
            nonblock: false,
            ofd: fresh_ofd(),
        };
        assert!(matches!(apply_setfl(&mut dir, true, true), FlFollow::Reject(e) if e == EINVAL));
        assert_eq!(fd_status_flags(&dir), 0);
        assert!(matches!(apply_setfl(&mut dir, false, true), FlFollow::Done));
        assert_eq!(fd_status_flags(&dir), 0x800);

        let mut con = Fd::console(false);
        assert!(matches!(
            apply_setfl(&mut con, true, false),
            FlFollow::Reject(e) if e == EINVAL
        ));
        assert_eq!(fd_status_flags(&con), 0);
        assert!(matches!(apply_setfl(&mut con, false, true), FlFollow::Done));
        assert_eq!(fd_status_flags(&con), 0x800);
        let mut out = Fd::console(true);
        assert!(matches!(apply_setfl(&mut out, false, true), FlFollow::Done));
        assert_eq!(fd_status_flags(&out), 1 | 0x800);
        while crate::input::with_input(|q| q.pop()).is_some() {}
        assert_eq!(console_read(0x1000, 1, true), EAGAIN);

        let id = push_test_pipe(false, false);
        let mut pend = Fd::Pipe { id, writable: true };
        assert!(matches!(
            apply_setfl(&mut pend, true, true),
            FlFollow::Reject(e) if e == EINVAL
        ));
        assert!(!pipe_end_nonblock(id, true));
        assert!(matches!(
            apply_setfl(&mut pend, false, true),
            FlFollow::Pipe(got, true) if got == id
        ));
        assert_eq!(pipe_set_nonblock(id, true, true), 0);
        assert!(pipe_end_nonblock(id, true));
        assert!(!pipe_end_nonblock(id, false));
        assert_eq!(fd_status_flags(&pend), 1 | 0x800);
        {
            let mut pipes = PIPES.lock();
            pipes[id].as_mut().unwrap().len = PIPE_CAP;
        }
        assert_eq!(pipe_write(id, b"xy"), EAGAIN);
        assert_eq!(pipe_set_nonblock(id, false, true), 0);
        {
            let mut pipes = PIPES.lock();
            let p = pipes[id].as_mut().unwrap();
            p.len = 0;
            p.head = 0;
        }
        let mut got = [0u8; 4];
        assert_eq!(pipe_read(id, &mut got), EAGAIN);
        assert_eq!(pipe_write(id, b"ab"), 2);
        assert_eq!(pipe_read(id, &mut got), 2);
        assert_eq!(&got[..2], b"ab");
        assert_eq!(pipe_read(id, &mut got), EAGAIN);
        {
            let mut pipes = PIPES.lock();
            pipes[id].as_mut().unwrap().len = PIPE_CAP - 1;
        }
        assert_eq!(pipe_write(id, b"zz"), 1);
        assert_eq!(pipe_write(id, b"q"), EAGAIN);
        {
            let mut pipes = PIPES.lock();
            let p = pipes[id].as_mut().unwrap();
            p.len = 0;
            p.writers = 0;
        }
        assert_eq!(pipe_read(id, &mut got), 0);
        {
            let mut pipes = PIPES.lock();
            pipes[id].as_mut().unwrap().readers = 0;
        }
        assert_eq!(pipe_write(id, b"q"), EPIPE);
        pipe_close_end(id, false);
        pipe_close_end(id, true);
        assert!(PIPES.lock()[id].is_none());

        // Блокирующий канал с местом не отдаёт EAGAIN. Пустой read не зовём.
        let idb = push_test_pipe(false, false);
        assert_eq!(pipe_write(idb, b"ab"), 2);
        let mut block = [0u8; 2];
        assert_eq!(pipe_read(idb, &mut block), 2);
        assert_eq!(&block, b"ab");
        assert!(!pipe_end_nonblock(idb, false));
        assert!(!pipe_end_nonblock(idb, true));
        pipe_close_end(idb, false);
        pipe_close_end(idb, true);

        let uid = crate::net::udp_open(false).expect("udp");
        let mut ufd = Fd::Udp { id: uid };
        assert!(matches!(apply_setfl(&mut ufd, false, true), FlFollow::Udp(got) if got == uid));
        assert!(crate::net::udp_set_nonblock(uid, true).is_ok());
        assert!(crate::net::udp_nonblock(uid));
        assert_eq!(fd_status_flags(&ufd), 2 | 0x800);
        assert!(matches!(apply_setfl(&mut ufd, true, true), FlFollow::Reject(e) if e == EINVAL));
        assert!(crate::net::udp_nonblock(uid));
        assert!(crate::net::udp_set_nonblock(64, true).is_err());
        crate::net::udp_close(uid);

        let tid = crate::net::tcp_open(false).expect("tcp");
        let mut tfd = Fd::Tcp { id: tid };
        assert!(matches!(apply_setfl(&mut tfd, false, true), FlFollow::Tcp(got) if got == tid));
        assert!(crate::net::tcp_set_nonblock(tid, true).is_ok());
        assert_eq!(fd_status_flags(&tfd), 1 | 0x800);
        crate::net::tcp_set_nonblock(tid, false).expect("clear");
        assert!(!crate::net::tcp_nonblock(tid));
        crate::net::tcp_close(tid);

        let u6 = crate::net6::udp_open(false).expect("udp6");
        let mut u6fd = Fd::Udp6 { id: u6 };
        assert!(matches!(apply_setfl(&mut u6fd, false, true), FlFollow::Udp6(got) if got == u6));
        assert!(crate::net6::udp_set_nonblock(u6, true).is_ok());
        assert_eq!(fd_status_flags(&u6fd), 2 | 0x800);
        crate::net6::udp_close(u6);

        let t6 = crate::net6::tcp_open(false).expect("tcp6");
        let mut t6fd = Fd::Tcp6 { id: t6 };
        assert!(matches!(apply_setfl(&mut t6fd, false, true), FlFollow::Tcp6(got) if got == t6));
        assert!(crate::net6::tcp_set_nonblock(t6, true).is_ok());
        assert_eq!(fd_status_flags(&t6fd), 1 | 0x800);
        crate::net6::tcp_close(t6);

        let nid = crate::netlink::open(2, 0, false).expect("nl");
        let mut nfd = Fd::Nl { id: nid };
        assert!(matches!(apply_setfl(&mut nfd, false, true), FlFollow::Nl(got) if got == nid));
        assert!(crate::netlink::set_nonblock(nid, true).is_ok());
        assert!(crate::netlink::nonblock(nid));
        assert_eq!(fd_status_flags(&nfd), 2 | 0x800);
        crate::netlink::close(nid);

        let eid = epoll_alloc().expect("ep");
        let mut ep = Fd::Epoll { id: eid };
        assert_eq!(fd_status_flags(&ep), 2);
        assert!(matches!(apply_setfl(&mut ep, true, true), FlFollow::Reject(e) if e == EINVAL));
        assert_eq!(fd_status_flags(&ep), 2);
        assert!(matches!(apply_setfl(&mut ep, false, true), FlFollow::Epoll(got) if got == eid));
        assert_eq!(epoll_set_nonblock(eid, true), 0);
        assert_eq!(fd_status_flags(&ep), 2 | 0x800);
        assert_eq!(epoll_set_nonblock(eid, false), 0);
        assert_eq!(fd_status_flags(&ep), 2);
        epoll_decref(eid);

        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn membarrier_global_barriers_other_cpus() {
        crate::serial_print!("test membarrier_global_barriers_other_cpus... ");
        // Ускоренные и частные команды не обещаны. Флаги — до работы.
        assert_eq!(sys_membarrier(0, 1, 0), EINVAL);
        assert_eq!(sys_membarrier(1, 1, 0), EINVAL);
        assert_eq!(sys_membarrier(2, 0, 0), EINVAL);
        assert_eq!(sys_membarrier(8, 0, 0), EINVAL);
        assert_eq!(sys_membarrier(0, 0, 0), 1);
        assert!(crate::smp::aps_online() >= 1, "no other cpu");
        let before = crate::smp::membarrier_hits();
        assert_eq!(sys_membarrier(1, 0, u64::MAX), 0);
        let n = u64::from(crate::smp::aps_online());
        assert_eq!(crate::smp::membarrier_hits().wrapping_sub(before), n);
        let mid = crate::smp::membarrier_hits();
        assert_eq!(sys_membarrier(1, 0, 0), 0);
        assert_eq!(crate::smp::membarrier_hits().wrapping_sub(mid), n);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn osync_write_hits_the_store_before_close() {
        crate::serial_print!("test osync_write_hits_the_store_before_close... ");
        // Плохой указатель — `EFAULT` до задачи. `F_SETFL` бит `O_SYNC` не принимает.
        let no_task_w = sys_write(1, 1, 1);
        let no_task_p = sys_pwrite(1, 1, 1, 0);
        let setfl = sys_fcntl(0, 4, 0x101000);

        fn plant(name: &str, body: &[u8]) -> bool {
            crate::fs::write_canon(name, body).is_ok()
        }
        let seeded = plant("/osync-plain", b"OLD")
            && plant("/osync-full", b"OLD")
            && plant("/osync-ds", b"OLD")
            && plant("/osync-hole", b"AB")
            && plant("/osync-big", b"OLD")
            && plant("/osync-app", b"OLD")
            && plant("/osync-send", b"OLD")
            && plant("/osync-at", b"OLD")
            && plant("/osync-ro", b"OLD")
            && plant("/osync-empty", b"OLD");

        fn snap(fd: &Fd) -> (u64, u64, Vec<u8>) {
            match fd {
                Fd::File { offset, dirty, .. } => {
                    (*offset, fd_status_flags(fd), dirty.clone().unwrap_or_default())
                }
                _ => (u64::MAX, fd_status_flags(fd), Vec::new()),
            }
        }

        // Без бита close не пишем: образ отбрасывается вместе с fd.
        let mut plain = file_at("/osync-plain", 2, 0);
        let plain_n = write_file_bytes(&mut plain, b"NEW");
        drop(plain);
        let plain_store = crate::fs::read_canon("/osync-plain");

        let mut full = file_sync("/osync-full", 2, 0, false, 0x101000);
        let full_n = write_file_bytes(&mut full, b"NEW");
        let (full_off, full_flags, full_dirty) = snap(&full);
        let full_store = crate::fs::read_canon("/osync-full");
        let set_ok = matches!(apply_setfl(&mut full, true, true), FlFollow::Done);
        let full_after = fd_status_flags(&full);
        drop(full);

        let mut ds = file_sync("/osync-ds", 2, 0, false, 0x1000);
        let ds_n = write_file_bytes(&mut ds, b"NEW");
        let (ds_off, ds_flags, _) = snap(&ds);
        let ds_store = crate::fs::read_canon("/osync-ds");
        drop(ds);

        let mut hole = file_sync("/osync-hole", 2, 5, false, 0x101000);
        let hole_n = pwrite_file_bytes(&mut hole, b"ZZ", 4);
        let (hole_off, _, hole_dirty) = snap(&hole);
        let hole_store = crate::fs::read_canon("/osync-hole");
        drop(hole);

        let mut big = file_sync("/osync-big", 2, DIRTY_CAP as u64, false, 0x101000);
        let big_rc = write_file_bytes(&mut big, b"Z");
        let (big_off, _, _) = snap(&big);
        let big_store = crate::fs::read_canon("/osync-big");
        drop(big);

        let mut app = file_sync("/osync-app", 2, 0, true, 0x101000);
        let app_n = write_file_bytes(&mut app, b"NEW");
        let (app_off, _, app_dirty) = snap(&app);
        let app_store = crate::fs::read_canon("/osync-app");
        drop(app);

        let mut send = file_sync("/osync-send", 2, 0, false, 0x101000);
        let send_rc = write_send_file(&mut send, b"NEW");
        let (send_off, _, _) = snap(&send);
        let send_store = crate::fs::read_canon("/osync-send");
        drop(send);

        let mut at = file_sync("/osync-at", 2, 0, false, 0x101000);
        let at_rc = write_file_at(&mut at, 1, b"XY", false);
        let (at_off, _, at_dirty) = snap(&at);
        let at_store = crate::fs::read_canon("/osync-at");
        drop(at);

        let mut ro = file_sync("/osync-ro", 0, 0, false, 0x101000);
        let ro_rc = write_file_bytes(&mut ro, b"NEW");
        let ro_store = crate::fs::read_canon("/osync-ro");
        drop(ro);

        let mut empty = file_sync("/osync-empty", 2, 0, false, 0x101000);
        let empty_n = write_file_bytes(&mut empty, b"");
        let empty_clean = matches!(empty, Fd::File { dirty: None, .. });
        let empty_store = crate::fs::read_canon("/osync-empty");
        drop(empty);

        let mut pipe = Fd::Pipe { id: 0, writable: true };
        let pipe_rc = write_file_bytes(&mut pipe, b"X");
        let pipe_pw = pwrite_file_bytes(&mut pipe, b"X", 0);
        drop(pipe);

        let names = [
            "/osync-plain",
            "/osync-full",
            "/osync-ds",
            "/osync-hole",
            "/osync-big",
            "/osync-app",
            "/osync-send",
            "/osync-at",
            "/osync-ro",
            "/osync-empty",
        ];
        let mut gone = true;
        for name in names {
            gone &= crate::fs::delete_canon(name);
        }

        assert!(seeded);
        assert_eq!(no_task_w, EFAULT);
        assert_eq!(no_task_p, EFAULT);
        assert_eq!(setfl, EINVAL);
        assert_eq!(plain_n, 3);
        assert_eq!(plain_store.as_deref(), Some(&b"OLD"[..]));
        assert_eq!(full_n, 3);
        assert_eq!(full_off, 3);
        assert_eq!(full_flags, 2 | 0x101000);
        assert_eq!(full_dirty.as_slice(), b"NEW");
        assert_eq!(full_store.as_deref(), Some(&b"NEW"[..]));
        assert!(set_ok);
        assert_eq!(full_after, 2 | 0x400 | 0x800 | 0x101000);
        assert_eq!(ds_n, 3);
        assert_eq!(ds_off, 3);
        assert_eq!(ds_flags & 0x1000, 0x1000);
        assert_eq!(ds_flags & 0x100000, 0);
        assert_eq!(ds_store.as_deref(), Some(&b"NEW"[..]));
        assert_eq!(hole_n, 2);
        assert_eq!(hole_off, 5);
        assert_eq!(hole_dirty.as_slice(), b"AB\0\0ZZ");
        assert_eq!(hole_store.as_deref(), Some(&b"AB\0\0ZZ"[..]));
        assert_eq!(big_rc, EFBIG);
        assert_eq!(big_off, DIRTY_CAP as u64);
        assert_eq!(big_store.as_deref(), Some(&b"OLD"[..]));
        assert_eq!(app_n, 3);
        assert_eq!(app_off, 0);
        assert_eq!(app_dirty.as_slice(), b"OLDNEW");
        assert_eq!(app_store.as_deref(), Some(&b"OLDNEW"[..]));
        assert_eq!(send_rc, Ok(3));
        assert_eq!(send_off, 3);
        assert_eq!(send_store.as_deref(), Some(&b"NEW"[..]));
        assert_eq!(at_rc, Ok(2));
        assert_eq!(at_off, 0);
        assert_eq!(at_dirty.as_slice(), b"OXY");
        assert_eq!(at_store.as_deref(), Some(&b"OXY"[..]));
        assert_eq!(ro_rc, EBADF);
        assert_eq!(ro_store.as_deref(), Some(&b"OLD"[..]));
        assert_eq!(empty_n, 0);
        assert!(empty_clean);
        assert_eq!(empty_store.as_deref(), Some(&b"OLD"[..]));
        assert_eq!(pipe_rc, EBADF);
        assert_eq!(pipe_pw, ESPIPE);
        assert!(gone);
        crate::serial_println!("[ok]");
    }

    fn file_fd(name: &str) -> Fd {
        Fd::File {
            name: name.into(),
            offset: 0,
            accmode: 2,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: None,
            ofd: fresh_ofd(),
        }
    }

    fn file_at(name: &str, accmode: u8, offset: u64) -> Fd {
        Fd::File {
            name: name.into(),
            offset,
            accmode,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: None,
            ofd: fresh_ofd(),
        }
    }

    fn file_sync(name: &str, accmode: u8, offset: u64, append: bool, bits: u64) -> Fd {
        Fd::File {
            name: name.into(),
            offset,
            accmode,
            append,
            sync: bits,
            nonblock: false,
            dirty: None,
            ofd: fresh_ofd(),
        }
    }

    fn file_append(name: &str) -> Fd {
        Fd::File {
            name: name.into(),
            offset: 0,
            accmode: 2,
            append: true,
            sync: 0,
            nonblock: false,
            dirty: None,
            ofd: fresh_ofd(),
        }
    }

    fn file_with_dirty(name: &str, bytes: &[u8]) -> Fd {
        Fd::File {
            name: name.into(),
            offset: 0,
            accmode: 2,
            append: false,
            sync: 0,
            nonblock: false,
            dirty: Some(bytes.to_vec()),
            ofd: fresh_ofd(),
        }
    }

    fn fd_off(fds: &Fds, fd: usize) -> u64 {
        match fds.get(fd).and_then(|s| s.as_ref()) {
            Some(Fd::File { offset, .. }) => *offset,
            _ => u64::MAX,
        }
    }

    fn fd_bytes(fds: &Fds, fd: usize) -> Vec<u8> {
        match fds.get(fd).and_then(|s| s.as_ref()) {
            Some(Fd::File {
                dirty: Some(data), ..
            }) => data.clone(),
            _ => Vec::new(),
        }
    }

    fn rec(kind: i16, whence: i16, start: i64, len: i64) -> RecLock {
        RecLock {
            l_type: kind,
            l_whence: whence,
            l_start: start,
            l_len: len,
            l_pid: 0,
            ofd: false,
        }
    }

    fn ofd_rec(kind: i16, whence: i16, start: i64, len: i64) -> RecLock {
        let mut req = rec(kind, whence, start, len);
        req.ofd = true;
        req
    }

    fn ofd_owner(fds: &Fds, fd: u64) -> u64 {
        fds.get(fd as usize)
            .and_then(|slot| slot.as_ref())
            .and_then(fd_ofd_id)
            .unwrap_or(0)
    }

    #[test_case]
    fn flock_locks_the_open_file_description() {
        crate::serial_print!("test flock_locks_the_open_file_description... ");
        // Чужой бит — EINVAL до таблицы. Верная операция без задачи — EPERM.
        assert_eq!(sys_flock(0, 0), EINVAL);
        assert_eq!(sys_flock(0, u64::from(LOCK_SH | LOCK_EX)), EINVAL);
        assert_eq!(sys_flock(0, u64::from(LOCK_NB)), EINVAL);
        assert_eq!(sys_flock(0, 0x10), EINVAL);
        assert_eq!(sys_flock(3, u64::from(LOCK_SH)), EPERM);
        assert_eq!(sys_flock(3, u64::from(LOCK_EX | LOCK_NB)), EPERM);
        assert_eq!(sys_flock(99, u64::from(LOCK_UN)), EPERM);

        let wrote = crate::fs::write_canon("/fl-a", b"abc");
        let mut first = Fds::new(alloc::vec![Some(file_fd("/fl-a"))]);
        let mut second = Fds::new(alloc::vec![Some(file_fd("/fl-a"))]);
        let ex = flock_once(&mut [&mut first], 0, 0, LOCK_EX);
        let again = flock_once(&mut [&mut first], 0, 0, LOCK_EX);
        let clash = flock_once(&mut [&mut first, &mut second], 1, 0, LOCK_EX);
        let dup = first[0].as_ref().unwrap().clone_fd();
        first.push(Some(dup));
        let shared = flock_once(&mut [&mut first], 0, 1, LOCK_EX);
        let released = flock_once(&mut [&mut first], 0, 1, LOCK_UN);
        let after_un = flock_once(&mut [&mut second], 0, 0, LOCK_EX);
        let _ = flock_once(&mut [&mut second], 0, 0, LOCK_UN);
        let mut parent = Fds::new(alloc::vec![Some(file_fd("/fl-a"))]);
        let parent_ex = flock_once(&mut [&mut parent], 0, 0, LOCK_EX);
        let mut child = parent.clone_for_fork();
        let child_ex = flock_once(&mut [&mut parent, &mut child], 1, 0, LOCK_EX);
        let mut outsider = Fds::new(alloc::vec![Some(file_fd("/fl-a"))]);
        parent[0].take();
        let held_by_child = flock_once(&mut [&mut child, &mut outsider], 1, 0, LOCK_EX);
        child[0].take();
        let after_both = flock_once(&mut [&mut outsider], 0, 0, LOCK_EX);
        let _ = flock_once(&mut [&mut outsider], 0, 0, LOCK_UN);
        let _ = flock_once(&mut [&mut second], 0, 0, LOCK_UN);

        let mut sh_a = Fds::new(alloc::vec![Some(file_fd("/fl-b"))]);
        let mut sh_b = Fds::new(alloc::vec![Some(file_fd("/fl-b"))]);
        let sh1 = flock_once(&mut [&mut sh_a], 0, 0, LOCK_SH);
        let sh2 = flock_once(&mut [&mut sh_a, &mut sh_b], 1, 0, LOCK_SH);
        let up = flock_once(&mut [&mut sh_a, &mut sh_b], 0, 0, LOCK_EX);
        let _ = flock_once(&mut [&mut sh_b], 0, 0, LOCK_UN);
        let kept = flock_once(&mut [&mut sh_a, &mut sh_b], 1, 0, LOCK_EX);
        let upgraded = flock_once(&mut [&mut sh_a], 0, 0, LOCK_EX);
        let still = flock_once(&mut [&mut sh_a, &mut sh_b], 1, 0, LOCK_SH);
        let _ = flock_once(&mut [&mut sh_a], 0, 0, LOCK_UN);

        let mut down = Fds::new(alloc::vec![Some(file_fd("/fl-b"))]);
        let mut down_b = Fds::new(alloc::vec![Some(file_fd("/fl-b"))]);
        let d_ex = flock_once(&mut [&mut down], 0, 0, LOCK_EX);
        let d_sh = flock_once(&mut [&mut down], 0, 0, LOCK_SH);
        let d_other = flock_once(&mut [&mut down, &mut down_b], 1, 0, LOCK_SH);
        let _ = flock_once(&mut [&mut down], 0, 0, LOCK_UN);
        let _ = flock_once(&mut [&mut down_b], 0, 0, LOCK_UN);

        let mut other_file = Fds::new(alloc::vec![Some(file_fd("/fl-c"))]);
        let separate = flock_once(&mut [&mut first, &mut other_file], 1, 0, LOCK_EX);
        let _ = flock_once(&mut [&mut other_file], 0, 0, LOCK_UN);
        let made_dir = crate::fs::mkdir("/fl-dir");
        let mut dir = Fds::new(alloc::vec![Some(Fd::Dir {
            prefix: "/fl-dir".into(),
            idx: 0,
            nonblock: false,
            ofd: fresh_ofd(),
        })]);
        let mut as_file = Fds::new(alloc::vec![Some(file_fd("/fl-dir"))]);
        let dir_ex = flock_once(&mut [&mut dir], 0, 0, LOCK_EX);
        let file_clash = flock_once(&mut [&mut dir, &mut as_file], 1, 0, LOCK_EX);
        let _ = flock_once(&mut [&mut dir], 0, 0, LOCK_UN);

        let mut con_a = Fds::new(alloc::vec![Some(Fd::console(false))]);
        let mut con_b = Fds::new(alloc::vec![Some(Fd::console(true))]);
        let con_ex = flock_once(&mut [&mut con_a], 0, 0, LOCK_EX);
        let con_clash = flock_once(&mut [&mut con_a, &mut con_b], 1, 0, LOCK_EX);
        let con_copy = con_a[0].as_ref().unwrap().clone_fd();
        con_a.push(Some(con_copy));
        let con_dup = flock_once(&mut [&mut con_a], 0, 1, LOCK_SH);
        let con_un = flock_once(&mut [&mut con_a], 0, 1, LOCK_UN);
        let con_free = flock_once(&mut [&mut con_b], 0, 0, LOCK_EX);
        let missing = flock_once(&mut [&mut con_b], 0, 5, LOCK_EX);
        let fresh_un = flock_once(&mut [&mut con_b], 0, 0, LOCK_UN);
        let via = crate::fs::read_canon("/fl-a");
        let _ = flock_once(&mut [&mut first], 0, 0, LOCK_EX);
        let via_locked = crate::fs::read_canon("/fl-a");
        let _ = flock_once(&mut [&mut first], 0, 0, LOCK_UN);

        let id = push_test_pipe(false, false);
        let mut ends = Fds::new(alloc::vec![
            Some(Fd::Pipe { id, writable: false }),
            Some(Fd::Pipe { id, writable: true }),
        ]);
        let read_ex = flock_once(&mut [&mut ends], 0, 0, LOCK_EX);
        let write_nb = flock_once(&mut [&mut ends], 0, 1, LOCK_EX);
        let read_copy = ends[0].as_ref().unwrap().clone_fd();
        ends.push(Some(read_copy));
        let read_dup = flock_once(&mut [&mut ends], 0, 2, LOCK_EX);
        let read_un = flock_once(&mut [&mut ends], 0, 2, LOCK_UN);
        let write_ok = flock_once(&mut [&mut ends], 0, 1, LOCK_EX);
        let id2 = push_test_pipe(false, false);
        let mut ends2 = Fds::new(alloc::vec![Some(Fd::Pipe {
            id: id2,
            writable: false,
        })]);
        let other_pipe = flock_once(&mut [&mut ends, &mut ends2], 1, 0, LOCK_EX);
        let closed_dup = finish_close(ends[2].take().unwrap(), 2, 0);
        let closed_rd = finish_close(ends[0].take().unwrap(), 0, 0);
        let closed_wr = finish_close(ends[1].take().unwrap(), 1, 0);
        let closed_2 = finish_close(ends2[0].take().unwrap(), 0, 0);

        let uid = crate::net::udp_open(false);
        let mut usock = Fds::new(alloc::vec![Some(Fd::Udp {
            id: uid.unwrap_or(0),
        })]);
        let u_ex = if uid.is_ok() {
            flock_once(&mut [&mut usock], 0, 0, LOCK_EX)
        } else {
            EINVAL
        };
        let u_mode = uid.map(crate::net::udp_flock).unwrap_or(0);
        if uid.is_ok() {
            let udp_copy = usock[0].as_ref().unwrap().clone_fd();
            usock.push(Some(udp_copy));
        }
        let u_sh = if uid.is_ok() {
            flock_once(&mut [&mut usock], 0, 1, LOCK_SH)
        } else {
            EINVAL
        };
        let u_mode2 = uid.map(crate::net::udp_flock).unwrap_or(0);
        let uid2 = crate::net::udp_open(false);
        let mut usock2 = Fds::new(alloc::vec![Some(Fd::Udp {
            id: uid2.unwrap_or(0),
        })]);
        let u_other = if uid.is_ok() && uid2.is_ok() {
            flock_once(&mut [&mut usock, &mut usock2], 1, 0, LOCK_EX)
        } else {
            EINVAL
        };
        let u_close = if uid.is_ok() {
            let dup_rc = finish_close(usock[1].take().unwrap(), 1, 0);
            let own_rc = finish_close(usock[0].take().unwrap(), 0, 0);
            dup_rc | own_rc
        } else {
            1
        };
        let uid3 = crate::net::udp_open(false);
        let recycled = uid3.map(crate::net::udp_flock).unwrap_or(1);
        if uid2.is_ok() {
            let _ = finish_close(usock2[0].take().unwrap(), 0, 0);
        }
        if let Ok(id) = uid3 {
            crate::net::udp_close(id);
        }

        let eid = epoll_alloc();
        let mut ep = Fds::new(alloc::vec![Some(Fd::Epoll {
            id: eid.unwrap_or(0),
        })]);
        let e_ex = if eid.is_ok() {
            flock_once(&mut [&mut ep], 0, 0, LOCK_EX)
        } else {
            EINVAL
        };
        let e_mode = eid.ok().and_then(epoll_flock).unwrap_or(0);
        if eid.is_ok() {
            let ep_copy = ep[0].as_ref().unwrap().clone_fd();
            ep.push(Some(ep_copy));
        }
        let e_un = if eid.is_ok() {
            flock_once(&mut [&mut ep], 0, 1, LOCK_UN)
        } else {
            EINVAL
        };
        let e_mode2 = eid.ok().and_then(epoll_flock).unwrap_or(1);
        let eid2 = epoll_alloc();
        let mut ep2 = Fds::new(alloc::vec![Some(Fd::Epoll {
            id: eid2.unwrap_or(0),
        })]);
        let e_other = if eid.is_ok() && eid2.is_ok() {
            flock_once(&mut [&mut ep, &mut ep2], 1, 0, LOCK_EX)
        } else {
            EINVAL
        };
        if eid.is_ok() {
            let _ = finish_close(ep[1].take().unwrap(), 1, 0);
            let _ = finish_close(ep[0].take().unwrap(), 0, 0);
        }
        if eid2.is_ok() {
            let _ = finish_close(ep2[0].take().unwrap(), 0, 0);
        }

        let _ = crate::fs::unlink("/fl-a");
        let _ = crate::fs::unlink("/fl-b");
        let _ = crate::fs::unlink("/fl-c");
        let _ = crate::fs::rmdir("/fl-dir");

        assert_eq!(wrote, Ok(3));
        assert_eq!(ex, 0);
        assert_eq!(again, 0);
        assert_eq!(clash, EWOULDBLOCK);
        assert_eq!(shared, 0);
        assert_eq!(released, 0);
        assert_eq!(after_un, 0);
        assert_eq!(parent_ex, 0);
        assert_eq!(child_ex, 0);
        assert_eq!(held_by_child, EWOULDBLOCK);
        assert_eq!(after_both, 0);
        assert_eq!(sh1, 0);
        assert_eq!(sh2, 0);
        assert_eq!(up, EWOULDBLOCK);
        assert_eq!(kept, EWOULDBLOCK);
        assert_eq!(upgraded, 0);
        assert_eq!(still, EWOULDBLOCK);
        assert_eq!(d_ex, 0);
        assert_eq!(d_sh, 0);
        assert_eq!(d_other, 0);
        assert_eq!(separate, 0);
        assert!(made_dir.is_ok());
        assert_eq!(dir_ex, 0);
        assert_eq!(file_clash, EWOULDBLOCK);
        assert_eq!(con_ex, 0);
        assert_eq!(con_clash, EWOULDBLOCK);
        assert_eq!(con_dup, 0);
        assert_eq!(con_un, 0);
        assert_eq!(con_free, 0);
        assert_eq!(missing, EBADF);
        assert_eq!(fresh_un, 0);
        assert_eq!(via.as_deref(), Some(&b"abc"[..]));
        assert_eq!(via_locked.as_deref(), Some(&b"abc"[..]));
        assert_eq!(read_ex, 0);
        assert_eq!(write_nb, EWOULDBLOCK);
        assert_eq!(read_dup, 0);
        assert_eq!(read_un, 0);
        assert_eq!(write_ok, 0);
        assert_eq!(other_pipe, 0);
        assert_eq!(closed_dup, 0);
        assert_eq!(closed_rd, 0);
        assert_eq!(closed_wr, 0);
        assert_eq!(closed_2, 0);
        assert!(uid.is_ok());
        assert_eq!(u_ex, 0);
        assert_eq!(u_mode, LOCK_EX);
        assert_eq!(u_sh, 0);
        assert_eq!(u_mode2, LOCK_SH);
        assert!(uid2.is_ok());
        assert_eq!(u_other, 0);
        assert_eq!(u_close, 0);
        assert!(uid3.is_ok());
        assert_eq!(recycled, 0);
        assert!(eid.is_ok());
        assert_eq!(e_ex, 0);
        assert_eq!(e_mode, LOCK_EX);
        assert_eq!(e_un, 0);
        assert_eq!(e_mode2, 0);
        assert!(eid2.is_ok());
        assert_eq!(e_other, 0);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn fcntl_record_locks_a_byte_range() {
        crate::serial_print!("test fcntl_record_locks_a_byte_range... ");
        // Верная команда без задачи — EPERM, до чтения указателя. Незнакомая — 0.
        assert_eq!(sys_fcntl(0, 5, 0), EPERM);
        assert_eq!(sys_fcntl(0, 6, 0), EPERM);
        assert_eq!(sys_fcntl(0, 7, 0), EPERM);
        assert_eq!(sys_fcntl(0, 12, 0), EPERM);
        assert_eq!(sys_fcntl(0, 13, 0), EPERM);
        assert_eq!(sys_fcntl(0, 14, 0), EPERM);
        assert_eq!(sys_fcntl(0, 36, 0), EPERM);
        assert_eq!(sys_fcntl(0, 37, 0), EPERM);
        assert_eq!(sys_fcntl(0, 38, 0), EPERM);
        assert_eq!(sys_fcntl(0, 99, 1), 0);

        let wrote = crate::fs::write_canon("/fc-a", b"abcdefgh");
        let wrote_b = crate::fs::write_canon("/fc-b", b"zz");

        let (bad_type, bad_whence, neg, overflow, bad_count, missing) = {
            let a = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let o = a.lock_owner();
            let bad_type = fcntl_record_in(&a, 0, o, 1, false, &rec(9, 0, 0, 1));
            let bad_whence = fcntl_record_in(&a, 0, o, 1, false, &rec(F_WRLCK, 7, 0, 1));
            let neg = fcntl_record_in(&a, 0, o, 1, false, &rec(F_WRLCK, 0, 0, -1));
            let overflow = fcntl_record_in(&a, 0, o, 1, false, &rec(F_WRLCK, 0, i64::MAX, 2));
            let bad_count = fcntl_record_count(o);
            let empty = Fds::new(alloc::vec![]);
            let missing = fcntl_record_in(&empty, 3, empty.lock_owner(), 1, false, &rec(F_WRLCK, 0, 0, 1));
            (bad_type, bad_whence, neg, overflow, bad_count, missing)
        };

        let (ro_w, wo_r, ro_u) = {
            let ro = Fds::new(alloc::vec![Some(file_at("/fc-a", 0, 0))]);
            let wo = Fds::new(alloc::vec![Some(file_at("/fc-a", 1, 0))]);
            let ro_w = fcntl_record_in(&ro, 0, ro.lock_owner(), 1, false, &rec(F_WRLCK, 0, 0, 1));
            let wo_r = fcntl_record_in(&wo, 0, wo.lock_owner(), 1, false, &rec(F_RDLCK, 0, 0, 1));
            let ro_u = fcntl_record_in(&ro, 0, ro.lock_owner(), 1, false, &rec(F_UNLCK, 0, 0, 1));
            (ro_w, wo_r, ro_u)
        };

        let (placed, clash, b_kept, a_kept, own_get, hit, wo_get, read_clash, separate) = {
            let a = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let ao = a.lock_owner();
            let placed = fcntl_record_in(&a, 0, ao, 4, false, &rec(F_WRLCK, 0, 0, 20));
            let b = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let bo = b.lock_owner();
            let clash = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 5, 1));
            let b_kept = fcntl_record_count(bo);
            let a_kept = fcntl_record_count(ao);
            let own_get = fcntl_record_in(&a, 0, ao, 4, true, &rec(F_WRLCK, 0, 0, 1));
            let hit = fcntl_record_in(&b, 0, bo, 9, true, &rec(F_WRLCK, 0, 5, 1));
            let wo = Fds::new(alloc::vec![Some(file_at("/fc-a", 1, 0))]);
            let wo_get = fcntl_record_in(&wo, 0, wo.lock_owner(), 3, true, &rec(F_RDLCK, 0, 0, 1));
            let read_clash = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_RDLCK, 0, 0, 1));
            let other = Fds::new(alloc::vec![Some(file_at("/fc-b", 2, 0))]);
            let separate = fcntl_record_in(&other, 0, other.lock_owner(), 3, false, &rec(F_WRLCK, 0, 0, 1));
            (placed, clash, b_kept, a_kept, own_get, hit, wo_get, read_clash, separate)
        };

        let (read_read, writer_blocked, writer_get) = {
            let a = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let b = Fds::new(alloc::vec![Some(file_at("/fc-a", 0, 0))]);
            let c = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let _ = fcntl_record_in(&a, 0, a.lock_owner(), 4, false, &rec(F_RDLCK, 0, 0, 10));
            let read_read = fcntl_record_in(&b, 0, b.lock_owner(), 8, false, &rec(F_RDLCK, 0, 0, 10));
            let writer_blocked = fcntl_record_in(&c, 0, c.lock_owner(), 9, false, &rec(F_WRLCK, 0, 0, 1));
            let writer_get = fcntl_record_in(&c, 0, c.lock_owner(), 9, true, &rec(F_WRLCK, 0, 0, 1));
            (read_read, writer_blocked, writer_get)
        };

        let (merged, split, hole_free, hole_side, hole_kept) = {
            let a = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let o = a.lock_owner();
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_WRLCK, 0, 0, 10));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_WRLCK, 0, 10, 10));
            let merged = fcntl_record_count(o);
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_WRLCK, 0, 0, 31));
            let _ = fcntl_record_in(&a, 0, o, 5, false, &rec(F_RDLCK, 0, 10, 10));
            let split = fcntl_record_count(o);
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_WRLCK, 0, 0, 30));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_UNLCK, 0, 10, 10));
            let b = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let bo = b.lock_owner();
            let hole_free = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 10, 10));
            let hole_side = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 0, 1));
            let hole_kept = fcntl_record_count(bo);
            (merged, split, hole_free, hole_side, hole_kept)
        };

        let (
            eof_before,
            eof_at,
            eof_get,
            neg_before,
            neg_at,
            neg_after,
            cur_before,
            cur_at,
            end_before,
            end_at,
            dirty_before,
            dirty_at,
        ) = {
            let a = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 15))]);
            let o = a.lock_owner();
            let b = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let bo = b.lock_owner();
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_WRLCK, 0, 4, 0));
            let eof_get = fcntl_record_in(&b, 0, bo, 9, true, &rec(F_WRLCK, 0, 100, 1));
            let eof_before = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 3, 1));
            let eof_at = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 4, 1));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_WRLCK, 0, 30, -10));
            let neg_before = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 19, 1));
            let neg_at = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 20, 1));
            let neg_after = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 30, 1));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_WRLCK, 1, 0, 4));
            let cur_before = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 14, 1));
            let cur_at = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 15, 1));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_WRLCK, 2, -2, 0));
            let end_before = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 5, 1));
            let end_at = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 6, 1));
            let _ = fcntl_record_in(&a, 0, o, 4, false, &rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_UNLCK, 0, 0, 0));
            let mut dirty_fd = file_at("/fc-a", 2, 0);
            if let Fd::File { dirty, .. } = &mut dirty_fd {
                *dirty = Some(alloc::vec![9, 9, 9, 9]);
            }
            let d = Fds::new(alloc::vec![Some(dirty_fd)]);
            let _ = fcntl_record_in(&d, 0, d.lock_owner(), 4, false, &rec(F_WRLCK, 2, 0, 1));
            let dirty_before = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 3, 1));
            let dirty_at = fcntl_record_in(&b, 0, bo, 9, false, &rec(F_WRLCK, 0, 4, 1));
            (
                eof_before,
                eof_at,
                eof_get,
                neg_before,
                neg_at,
                neg_after,
                cur_before,
                cur_at,
                end_before,
                end_at,
                dirty_before,
                dirty_at,
            )
        };

        let (made_dir, dir_read, dir_write, file_clash, dir_other) = {
            let made_dir = crate::fs::mkdir("/fc-dir");
            let dir = Fds::new(alloc::vec![Some(Fd::Dir {
                prefix: "/fc-dir".into(),
                idx: 0,
                nonblock: false,
                ofd: fresh_ofd(),
            })]);
            let as_file = Fds::new(alloc::vec![Some(file_at("/fc-dir", 2, 0))]);
            let other = Fds::new(alloc::vec![Some(file_at("/fc-b", 2, 0))]);
            let dir_read = fcntl_record_in(&dir, 0, dir.lock_owner(), 1, false, &rec(F_RDLCK, 0, 0, 1));
            let dir_write = fcntl_record_in(&dir, 0, dir.lock_owner(), 1, false, &rec(F_WRLCK, 0, 0, 1));
            let file_clash = fcntl_record_in(
                &as_file,
                0,
                as_file.lock_owner(),
                2,
                false,
                &rec(F_WRLCK, 0, 0, 1),
            );
            let dir_other = fcntl_record_in(&other, 0, other.lock_owner(), 3, false, &rec(F_WRLCK, 0, 0, 1));
            (made_dir, dir_read, dir_write, file_clash, dir_other)
        };

        let (fcntl_under_flock, flock_still, flock_under_fcntl, fcntl_still) = {
            let mut first = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let second = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let mut third = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let _ = flock_once(&mut [&mut first], 0, 0, LOCK_EX);
            let fcntl_under_flock =
                fcntl_record_in(&second, 0, second.lock_owner(), 2, false, &rec(F_WRLCK, 0, 0, 1));
            let flock_still = flock_once(&mut [&mut first, &mut third], 1, 0, LOCK_EX);
            let _ = flock_once(&mut [&mut first], 0, 0, LOCK_UN);
            let mut fourth = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let flock_under_fcntl = flock_once(&mut [&mut fourth], 0, 0, LOCK_EX);
            let fcntl_still =
                fcntl_record_in(&third, 0, third.lock_owner(), 3, false, &rec(F_WRLCK, 0, 0, 1));
            (fcntl_under_flock, flock_still, flock_under_fcntl, fcntl_still)
        };

        let via = {
            let a = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let _ = fcntl_record_in(&a, 0, a.lock_owner(), 1, false, &rec(F_WRLCK, 0, 0, 0));
            crate::fs::read_canon("/fc-a")
        };

        let (after_one, still_b) = {
            let mut t = Fds::new(alloc::vec![
                Some(file_at("/fc-a", 2, 0)),
                Some(file_at("/fc-a", 2, 0)),
                Some(file_at("/fc-b", 2, 0)),
            ]);
            let o = t.lock_owner();
            let _ = fcntl_record_in(&t, 0, o, 1, false, &rec(F_WRLCK, 0, 0, 0));
            let _ = fcntl_record_in(&t, 2, o, 1, false, &rec(F_WRLCK, 0, 0, 0));
            let obj = t[1].take().unwrap();
            let _ = finish_close(obj, 1, o);
            let other = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let other_b = Fds::new(alloc::vec![Some(file_at("/fc-b", 2, 0))]);
            let after_one =
                fcntl_record_in(&other, 0, other.lock_owner(), 2, false, &rec(F_WRLCK, 0, 0, 1));
            let still_b =
                fcntl_record_in(&other_b, 0, other_b.lock_owner(), 2, false, &rec(F_WRLCK, 0, 0, 1));
            (after_one, still_b)
        };

        let (owners_differ, child_clash, after_child_close, after_parent_close) = {
            let mut parent = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let po = parent.lock_owner();
            let _ = fcntl_record_in(&parent, 0, po, 1, false, &rec(F_WRLCK, 0, 0, 4));
            let mut child = parent.clone_for_fork();
            let co = child.lock_owner();
            let owners_differ = po != co;
            let child_clash = fcntl_record_in(&child, 0, co, 2, false, &rec(F_WRLCK, 0, 0, 1));
            let obj = child[0].take().unwrap();
            let _ = finish_close(obj, 0, co);
            let other = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let oo = other.lock_owner();
            let after_child_close = fcntl_record_in(&other, 0, oo, 3, false, &rec(F_WRLCK, 0, 0, 1));
            let pobj = parent[0].take().unwrap();
            let _ = finish_close(pobj, 0, po);
            let after_parent_close = fcntl_record_in(&other, 0, oo, 3, false, &rec(F_WRLCK, 0, 0, 1));
            (owners_differ, child_clash, after_child_close, after_parent_close)
        };

        let shared_close = {
            let p = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let mut q = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            let o = p.lock_owner();
            let _ = fcntl_record_in(&p, 0, o, 1, false, &rec(F_WRLCK, 0, 0, 8));
            let obj = q[0].take().unwrap();
            let _ = finish_close(obj, 0, o);
            let other = Fds::new(alloc::vec![Some(file_at("/fc-a", 2, 0))]);
            fcntl_record_in(&other, 0, other.lock_owner(), 2, false, &rec(F_WRLCK, 0, 0, 1))
        };

        let _ = crate::fs::unlink("/fc-a");
        let _ = crate::fs::unlink("/fc-b");
        let _ = crate::fs::rmdir("/fc-dir");

        assert_eq!(wrote, Ok(8));
        assert_eq!(wrote_b, Ok(2));
        assert_eq!(bad_type, Err(EINVAL));
        assert_eq!(bad_whence, Err(EINVAL));
        assert_eq!(neg, Err(EINVAL));
        assert_eq!(overflow, Err(EINVAL));
        assert_eq!(bad_count, 0);
        assert_eq!(missing, Err(EBADF));
        assert_eq!(ro_w, Err(EBADF));
        assert_eq!(wo_r, Err(EBADF));
        assert_eq!(ro_u, Ok(RecAns::Placed));
        assert_eq!(placed, Ok(RecAns::Placed));
        assert_eq!(clash, Err(EAGAIN));
        assert_eq!(b_kept, 0);
        assert_eq!(a_kept, 1);
        assert_eq!(own_get, Ok(RecAns::Clear));
        assert_eq!(
            hit,
            Ok(RecAns::Blocked(RecHit {
                l_type: F_WRLCK,
                l_start: 0,
                l_len: 20,
                l_pid: 4,
            }))
        );
        assert_eq!(
            wo_get,
            Ok(RecAns::Blocked(RecHit {
                l_type: F_WRLCK,
                l_start: 0,
                l_len: 20,
                l_pid: 4,
            }))
        );
        assert_eq!(read_clash, Err(EAGAIN));
        assert_eq!(separate, Ok(RecAns::Placed));
        assert_eq!(read_read, Ok(RecAns::Placed));
        assert_eq!(writer_blocked, Err(EAGAIN));
        assert_eq!(
            writer_get,
            Ok(RecAns::Blocked(RecHit {
                l_type: F_RDLCK,
                l_start: 0,
                l_len: 10,
                l_pid: 4,
            }))
        );
        assert_eq!(merged, 1);
        assert_eq!(split, 3);
        assert_eq!(hole_free, Ok(RecAns::Placed));
        assert_eq!(hole_side, Err(EAGAIN));
        assert_eq!(hole_kept, 1);
        assert_eq!(eof_before, Ok(RecAns::Placed));
        assert_eq!(eof_at, Err(EAGAIN));
        assert_eq!(
            eof_get,
            Ok(RecAns::Blocked(RecHit {
                l_type: F_WRLCK,
                l_start: 4,
                l_len: 0,
                l_pid: 4,
            }))
        );
        assert_eq!(neg_before, Ok(RecAns::Placed));
        assert_eq!(neg_at, Err(EAGAIN));
        assert_eq!(neg_after, Ok(RecAns::Placed));
        assert_eq!(cur_before, Ok(RecAns::Placed));
        assert_eq!(cur_at, Err(EAGAIN));
        assert_eq!(end_before, Ok(RecAns::Placed));
        assert_eq!(end_at, Err(EAGAIN));
        assert_eq!(dirty_before, Ok(RecAns::Placed));
        assert_eq!(dirty_at, Err(EAGAIN));
        assert!(made_dir.is_ok());
        assert_eq!(dir_read, Ok(RecAns::Placed));
        assert_eq!(dir_write, Err(EBADF));
        assert_eq!(file_clash, Err(EAGAIN));
        assert_eq!(dir_other, Ok(RecAns::Placed));
        assert_eq!(fcntl_under_flock, Ok(RecAns::Placed));
        assert_eq!(flock_still, EWOULDBLOCK);
        assert_eq!(flock_under_fcntl, 0);
        assert_eq!(fcntl_still, Err(EAGAIN));
        assert_eq!(via.as_deref(), Some(&b"abcdefgh"[..]));
        assert_eq!(after_one, Ok(RecAns::Placed));
        assert_eq!(still_b, Err(EAGAIN));
        assert!(owners_differ);
        assert_eq!(child_clash, Err(EAGAIN));
        assert_eq!(after_child_close, Err(EAGAIN));
        assert_eq!(after_parent_close, Ok(RecAns::Placed));
        assert_eq!(shared_close, Ok(RecAns::Placed));
        crate::serial_println!("[ok]");
    }

    /// Канал, сокет и epoll отвергаются. Кольцо канала — 64 КиБ на стеке,
    /// поэтому проверка не сидит внутри длинного теста.
    #[test_case]
    fn fcntl_record_rejects_a_pipe_socket_and_epoll() {
        crate::serial_print!("test fcntl_record_rejects_a_pipe_socket_and_epoll... ");
        let con = Fds::new(alloc::vec![Some(Fd::console(false))]);
        let con_rc = fcntl_record_in(&con, 0, con.lock_owner(), 1, false, &rec(F_WRLCK, 0, 0, 1));
        let con_ofd = fcntl_record_in(
            &con,
            0,
            ofd_owner(&con, 0),
            1,
            false,
            &ofd_rec(F_WRLCK, 0, 0, 1),
        );
        let id = push_test_pipe(false, false);
        let mut ends = Fds::new(alloc::vec![Some(Fd::Pipe { id, writable: false })]);
        let pipe_rc = fcntl_record_in(&ends, 0, ends.lock_owner(), 1, false, &rec(F_WRLCK, 0, 0, 1));
        let pipe_ofd = fcntl_record_in(&ends, 0, 0, 1, false, &ofd_rec(F_WRLCK, 0, 0, 1));
        let obj = ends[0].take().unwrap();
        let closed = finish_close(obj, 0, 0);
        let uid = crate::net::udp_open(false);
        let udp_ok = uid.is_ok();
        let udp_rc = if let Ok(id) = uid {
            let mut sock = Fds::new(alloc::vec![Some(Fd::Udp { id })]);
            let rc = fcntl_record_in(&sock, 0, sock.lock_owner(), 1, false, &rec(F_WRLCK, 0, 0, 1));
            let ofd_rc = fcntl_record_in(&sock, 0, 0, 1, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            let obj = sock[0].take().unwrap();
            let _ = finish_close(obj, 0, 0);
            (rc, ofd_rc)
        } else {
            (Err(EINVAL), Err(EINVAL))
        };
        let eid = epoll_alloc();
        let ep_ok = eid.is_ok();
        let ep_rc = if let Ok(id) = eid {
            let mut ep = Fds::new(alloc::vec![Some(Fd::Epoll { id })]);
            let rc = fcntl_record_in(&ep, 0, ep.lock_owner(), 1, false, &rec(F_WRLCK, 0, 0, 1));
            let ofd_rc = fcntl_record_in(&ep, 0, 0, 1, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            let obj = ep[0].take().unwrap();
            let _ = finish_close(obj, 0, 0);
            (rc, ofd_rc)
        } else {
            (Err(EINVAL), Err(EINVAL))
        };
        drop(con);
        drop(ends);
        assert_eq!(con_rc, Err(EINVAL));
        assert_eq!(con_ofd, Err(EINVAL));
        assert_eq!(pipe_rc, Err(EINVAL));
        assert_eq!(pipe_ofd, Err(EINVAL));
        assert_eq!(closed, 0);
        assert!(udp_ok);
        assert_eq!(udp_rc, (Err(EINVAL), Err(EINVAL)));
        assert!(ep_ok);
        assert_eq!(ep_rc, (Err(EINVAL), Err(EINVAL)));
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn fcntl_ofd_follows_the_open_description() {
        crate::serial_print!("test fcntl_ofd_follows_the_open_description... ");
        let wrote = crate::fs::write_canon("/ofd-a", b"abcdefgh");

        let (
            differ,
            placed,
            clash,
            b_count,
            beside,
            replaced,
            a_count,
            own_get,
            posix_blocked,
            posix_count,
            get_ofd,
            ofd_cleared,
            posix_after,
            ofd_then,
            get_posix,
            bad_pid,
            bad_count,
            missing,
        ) = {
            let t = Fds::new(alloc::vec![
                Some(file_at("/ofd-a", 2, 0)),
                Some(file_at("/ofd-a", 2, 0)),
            ]);
            let id0 = ofd_owner(&t, 0);
            let id1 = ofd_owner(&t, 1);
            let po = t.lock_owner();
            let differ = id0 != id1 && id0 != po && id1 != po && id0 != 0;
            let placed = fcntl_record_in(&t, 0, id0, 4, false, &ofd_rec(F_WRLCK, 0, 0, 10));
            let clash = fcntl_record_in(&t, 1, id1, 9, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            let b_count = fcntl_record_count(id1);
            let beside = fcntl_record_in(&t, 1, id1, 9, false, &ofd_rec(F_WRLCK, 0, 10, 1));
            let replaced = fcntl_record_in(&t, 0, id0, 4, false, &ofd_rec(F_WRLCK, 0, 0, 10));
            let a_count = fcntl_record_count(id0);
            let own_get = fcntl_record_in(&t, 0, id0, 4, true, &ofd_rec(F_WRLCK, 0, 0, 1));
            let posix_blocked = fcntl_record_in(&t, 0, po, 7, false, &rec(F_WRLCK, 0, 0, 1));
            let posix_count = fcntl_record_count(po);
            let get_ofd = fcntl_record_in(&t, 0, po, 7, true, &rec(F_RDLCK, 0, 0, 1));
            let _ = fcntl_record_in(&t, 0, id0, 4, false, &ofd_rec(F_UNLCK, 0, 0, 0));
            let _ = fcntl_record_in(&t, 1, id1, 9, false, &ofd_rec(F_UNLCK, 0, 10, 1));
            let ofd_cleared = fcntl_record_count(id0) + fcntl_record_count(id1);
            let posix_after = fcntl_record_in(&t, 0, po, 7, false, &rec(F_WRLCK, 0, 0, 4));
            let ofd_then = fcntl_record_in(&t, 1, id1, 9, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            let get_posix = fcntl_record_in(&t, 1, id1, 9, true, &ofd_rec(F_WRLCK, 0, 0, 1));
            let mut bad = ofd_rec(F_WRLCK, 0, 20, 1);
            bad.l_pid = 3;
            let bad_pid = fcntl_record_in(&t, 1, id1, 9, false, &bad);
            let bad_count = fcntl_record_count(id1);
            let empty = Fds::new(alloc::vec![]);
            let missing = fcntl_record_in(&empty, 3, 99, 1, false, &bad);
            (
                differ,
                placed,
                clash,
                b_count,
                beside,
                replaced,
                a_count,
                own_get,
                posix_blocked,
                posix_count,
                get_ofd,
                ofd_cleared,
                posix_after,
                ofd_then,
                get_posix,
                bad_pid,
                bad_count,
                missing,
            )
        };

        let via = {
            let a = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let _ = fcntl_record_in(&a, 0, ofd_owner(&a, 0), 1, false, &ofd_rec(F_WRLCK, 0, 0, 0));
            crate::fs::read_canon("/ofd-a")
        };

        let (flock_ex, ofd_ok, flock_still, flock_free, ofd_still) = {
            let mut first = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let second = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let mut third = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let flock_ex = flock_once(&mut [&mut first], 0, 0, LOCK_EX);
            let ofd_ok = fcntl_record_in(
                &second,
                0,
                ofd_owner(&second, 0),
                1,
                false,
                &ofd_rec(F_WRLCK, 0, 0, 4),
            );
            let flock_still = flock_once(&mut [&mut first, &mut third], 1, 0, LOCK_EX);
            let _ = flock_once(&mut [&mut first], 0, 0, LOCK_UN);
            let mut fourth = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let flock_free = flock_once(&mut [&mut fourth], 0, 0, LOCK_EX);
            let fifth = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let ofd_still = fcntl_record_in(
                &fifth,
                0,
                ofd_owner(&fifth, 0),
                2,
                false,
                &ofd_rec(F_WRLCK, 0, 0, 1),
            );
            (flock_ex, ofd_ok, flock_still, flock_free, ofd_still)
        };

        let _ = crate::fs::unlink("/ofd-a");

        assert_eq!(wrote, Ok(8));
        assert!(differ);
        assert_eq!(placed, Ok(RecAns::Placed));
        assert_eq!(clash, Err(EAGAIN));
        assert_eq!(b_count, 0);
        assert_eq!(beside, Ok(RecAns::Placed));
        assert_eq!(replaced, Ok(RecAns::Placed));
        assert_eq!(a_count, 1);
        assert_eq!(own_get, Ok(RecAns::Clear));
        assert_eq!(posix_blocked, Err(EAGAIN));
        assert_eq!(posix_count, 0);
        assert_eq!(
            get_ofd,
            Ok(RecAns::Blocked(RecHit {
                l_type: F_WRLCK,
                l_start: 0,
                l_len: 10,
                l_pid: -1,
            }))
        );
        assert_eq!(ofd_cleared, 0);
        assert_eq!(posix_after, Ok(RecAns::Placed));
        assert_eq!(ofd_then, Err(EAGAIN));
        assert_eq!(
            get_posix,
            Ok(RecAns::Blocked(RecHit {
                l_type: F_WRLCK,
                l_start: 0,
                l_len: 4,
                l_pid: 7,
            }))
        );
        assert_eq!(bad_pid, Err(EINVAL));
        assert_eq!(bad_count, 0);
        assert_eq!(missing, Err(EBADF));
        assert_eq!(via.as_deref(), Some(&b"abcdefgh"[..]));
        assert_eq!(flock_ex, 0);
        assert_eq!(ofd_ok, Ok(RecAns::Placed));
        assert_eq!(flock_still, EWOULDBLOCK);
        assert_eq!(flock_free, 0);
        assert_eq!(ofd_still, Err(EAGAIN));
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn fcntl_ofd_lives_until_the_last_close() {
        crate::serial_print!("test fcntl_ofd_lives_until_the_last_close... ");
        let wrote = crate::fs::write_canon("/ofd-a", b"abcdefgh");
        let wrote_b = crate::fs::write_canon("/ofd-b", b"zz");

        let (
            same,
            placed,
            shared_set,
            count,
            blocked,
            posix_kept,
            other_file,
            after_dup,
            ofd_left,
            posix_left,
            after_last,
        ) = {
            let mut t = Fds::new(alloc::vec![
                Some(file_at("/ofd-a", 2, 0)),
                Some(file_at("/ofd-b", 2, 0)),
            ]);
            let duped = t[0].as_ref().unwrap().clone_fd();
            t.push(Some(duped));
            let id0 = ofd_owner(&t, 0);
            let id2 = ofd_owner(&t, 2);
            let po = t.lock_owner();
            let same = id0 == id2 && id0 != 0;
            let placed = fcntl_record_in(&t, 0, id0, 1, false, &ofd_rec(F_WRLCK, 0, 0, 4));
            let shared_set = fcntl_record_in(&t, 2, id2, 1, false, &ofd_rec(F_WRLCK, 0, 0, 4));
            let count = fcntl_record_count(id0);
            let _ = fcntl_record_in(&t, 0, po, 1, false, &rec(F_WRLCK, 0, 4, 4));
            let other = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let oid = ofd_owner(&other, 0);
            let blocked = fcntl_record_in(&other, 0, oid, 2, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            let obj = t[1].take().unwrap();
            let _ = finish_close(obj, 1, po);
            let posix_kept = fcntl_record_count(po);
            let other_file = fcntl_record_count(id0);
            let obj = t[2].take().unwrap();
            let _ = finish_close(obj, 2, po);
            let after_dup = fcntl_record_in(&other, 0, oid, 2, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            let ofd_left = fcntl_record_count(id0);
            let posix_left = fcntl_record_count(po);
            let obj = t[0].take().unwrap();
            let _ = finish_close(obj, 0, po);
            let after_last = fcntl_record_in(&other, 0, oid, 2, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            (
                same,
                placed,
                shared_set,
                count,
                blocked,
                posix_kept,
                other_file,
                after_dup,
                ofd_left,
                posix_left,
                after_last,
            )
        };

        let (shared, child_set, parent_set, fork_count, fork_blocked, after_child, after_parent) = {
            let mut parent = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let mut child = parent.clone_for_fork();
            let idp = ofd_owner(&parent, 0);
            let idc = ofd_owner(&child, 0);
            let shared = idp == idc && parent.lock_owner() != child.lock_owner();
            let child_set = fcntl_record_in(&child, 0, idc, 2, false, &ofd_rec(F_WRLCK, 0, 0, 4));
            let parent_set = fcntl_record_in(&parent, 0, idp, 1, false, &ofd_rec(F_WRLCK, 0, 0, 4));
            let fork_count = fcntl_record_count(idp);
            let other = Fds::new(alloc::vec![Some(file_at("/ofd-a", 2, 0))]);
            let oid = ofd_owner(&other, 0);
            let fork_blocked = fcntl_record_in(&other, 0, oid, 3, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            let obj = child[0].take().unwrap();
            let _ = finish_close(obj, 0, child.lock_owner());
            let after_child = fcntl_record_in(&other, 0, oid, 3, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            let obj = parent[0].take().unwrap();
            let _ = finish_close(obj, 0, parent.lock_owner());
            let after_parent = fcntl_record_in(&other, 0, oid, 3, false, &ofd_rec(F_WRLCK, 0, 0, 1));
            (
                shared,
                child_set,
                parent_set,
                fork_count,
                fork_blocked,
                after_child,
                after_parent,
            )
        };

        let _ = crate::fs::unlink("/ofd-a");
        let _ = crate::fs::unlink("/ofd-b");

        assert_eq!(wrote, Ok(8));
        assert_eq!(wrote_b, Ok(2));
        assert!(same);
        assert_eq!(placed, Ok(RecAns::Placed));
        assert_eq!(shared_set, Ok(RecAns::Placed));
        assert_eq!(count, 1);
        assert_eq!(blocked, Err(EAGAIN));
        assert_eq!(posix_kept, 1);
        assert_eq!(other_file, 1);
        assert_eq!(after_dup, Err(EAGAIN));
        assert_eq!(ofd_left, 1);
        assert_eq!(posix_left, 0);
        assert_eq!(after_last, Ok(RecAns::Placed));
        assert!(shared);
        assert_eq!(child_set, Ok(RecAns::Placed));
        assert_eq!(parent_set, Ok(RecAns::Placed));
        assert_eq!(fork_count, 1);
        assert_eq!(fork_blocked, Err(EAGAIN));
        assert_eq!(after_child, Err(EAGAIN));
        assert_eq!(after_parent, Ok(RecAns::Placed));
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn sendfile_copies_a_regular_file() {
        crate::serial_print!("test sendfile_copies_a_regular_file... ");
        // Указатель смещения — аргумент пользователя. Без задачи номер не ищем.
        let no_task = sys_sendfile(0, 0, 0, 0);
        let no_task_huge = sys_sendfile(0, 0, 0, 1u64 << 63);

        let wrote_in = crate::fs::write_canon("/sf-in", b"abcdef");
        let wrote_out = crate::fs::write_canon("/sf-out", b"XYZW");
        let wrote_same = crate::fs::write_canon("/sf-same", b"abcdef");
        let wrote_self = crate::fs::write_canon("/sf-self", b"abcdef");
        let wrote_gap = crate::fs::write_canon("/sf-gap", b"ab");
        let wrote_store = crate::fs::write_canon("/sf-store", b"store");
        let wrote_one = crate::fs::write_canon("/sf-one", b"Q");
        let _ = crate::fs::write_canon("/sf-fromd", b"");
        let _ = crate::fs::write_canon("/sf-big", b"");

        let mut table = Fds::new(alloc::vec![
            Some(file_at("/sf-in", 2, 0)),
            Some(file_at("/sf-out", 2, 0)),
            Some(file_at("/sf-in", 1, 0)),
            Some(file_at("/sf-out", 0, 0)),
            Some(file_append("/sf-out")),
            Some(Fd::Dir {
                prefix: "/".into(),
                idx: 0,
                nonblock: false,
                ofd: fresh_ofd(),
            }),
            Some(file_at("/sf-same", 2, 0)),
            Some(file_at("/sf-gap", 2, 4)),
            Some(file_with_dirty("/sf-store", b"DIRTY")),
            Some(file_at("/sf-big", 2, DIRTY_CAP as u64)),
            Some(file_at("/sf-in", 2, 0)),
            Some(file_at("/sf-self", 2, 4)),
            Some(file_at("/sf-fromd", 2, 0)),
            Some(file_at("/sf-one", 2, 0)),
        ]);
        let zero = sendfile_fds(&mut [&mut table], 0, 1, 0, 0, None, 0);
        let zero_in = fd_off(&table, 0);
        let missing = sendfile_fds(&mut [&mut table], 0, 30, 0, 0, None, 2);
        let write_only = sendfile_fds(&mut [&mut table], 0, 1, 0, 2, None, 2);
        let read_only = sendfile_fds(&mut [&mut table], 0, 3, 0, 0, None, 2);
        let append = sendfile_fds(&mut [&mut table], 0, 4, 0, 0, None, 2);
        let append_dirty = fd_bytes(&table, 4);
        let mut neg = -1i64;
        let negative = sendfile_fds(&mut [&mut table], 0, 1, 0, 0, Some(&mut neg), 2);
        let huge = sendfile_fds(&mut [&mut table], 0, 1, 0, 0, None, 1u64 << 63);
        let mut overflow_at = i64::MAX;
        let overflow = sendfile_fds(&mut [&mut table], 0, 1, 0, 0, Some(&mut overflow_at), 2);
        let mut dir_at = 0i64;
        let dir_off = sendfile_fds(&mut [&mut table], 0, 1, 0, 5, Some(&mut dir_at), 1);
        let dir_null = sendfile_fds(&mut [&mut table], 0, 1, 0, 5, None, 1);
        let in_before = fd_off(&table, 0);
        let first = sendfile_fds(&mut [&mut table], 0, 1, 0, 0, None, 2);
        let second = sendfile_fds(&mut [&mut table], 0, 1, 0, 0, None, 2);
        let mut at = 4i64;
        let third = sendfile_fds(&mut [&mut table], 0, 1, 0, 0, Some(&mut at), 2);
        let in_after = fd_off(&table, 0);
        let out_after = fd_off(&table, 1);
        let out_bytes = fd_bytes(&table, 1);
        let fourth = sendfile_fds(&mut [&mut table], 0, 1, 0, 0, Some(&mut at), 2);
        let same = sendfile_fds(&mut [&mut table], 0, 6, 0, 6, None, 3);
        let same_off = fd_off(&table, 6);
        let same_bytes = fd_bytes(&table, 6);
        let mut self_at = 1i64;
        let crossed = sendfile_fds(&mut [&mut table], 0, 11, 0, 11, Some(&mut self_at), 2);
        let crossed_off = fd_off(&table, 11);
        let crossed_bytes = fd_bytes(&table, 11);
        let gap = sendfile_fds(&mut [&mut table], 0, 7, 0, 10, None, 2);
        let gap_bytes = fd_bytes(&table, 7);
        let gap_off = fd_off(&table, 7);
        let from_dirty = sendfile_fds(&mut [&mut table], 0, 12, 0, 8, None, 8);
        let dirty_bytes = fd_bytes(&table, 12);
        let big = sendfile_fds(&mut [&mut table], 0, 9, 0, 13, None, 1);
        let one_off = fd_off(&table, 13);
        let big_off = fd_off(&table, 9);
        let big_bytes = fd_bytes(&table, 9);
        let obj = table[1].take().unwrap();
        let closed = finish_close(obj, 1, 0);
        drop(table);

        let uid = crate::net::udp_open(true);
        let udp_ok = uid.is_ok();
        let (udp_out, udp_in, udp_espipe, udp_off) = if let Ok(id) = uid {
            let mut sock = Fds::new(alloc::vec![
                Some(file_at("/sf-in", 2, 0)),
                Some(Fd::Udp { id }),
            ]);
            let out = sendfile_fds(&mut [&mut sock], 0, 1, 0, 0, None, 2);
            let inn = sendfile_fds(&mut [&mut sock], 0, 0, 0, 1, None, 2);
            let mut at = 0i64;
            let es = sendfile_fds(&mut [&mut sock], 0, 0, 0, 1, Some(&mut at), 1);
            let off = fd_off(&sock, 0);
            let obj = sock[1].take().unwrap();
            let _ = finish_close(obj, 1, 0);
            drop(sock);
            (out, inn, es, off)
        } else {
            (0, 0, 0, 0)
        };
        let eid = epoll_alloc();
        let ep_ok = eid.is_ok();
        let (ep_out, ep_in) = if let Ok(id) = eid {
            let mut ep = Fds::new(alloc::vec![
                Some(file_at("/sf-in", 2, 0)),
                Some(Fd::Epoll { id }),
            ]);
            let out = sendfile_fds(&mut [&mut ep], 0, 1, 0, 0, None, 2);
            let inn = sendfile_fds(&mut [&mut ep], 0, 0, 0, 1, None, 2);
            let obj = ep[1].take().unwrap();
            let _ = finish_close(obj, 1, 0);
            drop(ep);
            (out, inn)
        } else {
            (0, 0)
        };

        let stored = crate::fs::read_canon("/sf-out");
        let source = crate::fs::read_canon("/sf-in");
        let store_kept = crate::fs::read_canon("/sf-store");

        assert_eq!(no_task, EPERM);
        assert_eq!(no_task_huge, EPERM);
        assert_eq!(wrote_in, Ok(6));
        assert_eq!(wrote_out, Ok(4));
        assert_eq!(wrote_same, Ok(6));
        assert_eq!(wrote_self, Ok(6));
        assert_eq!(wrote_gap, Ok(2));
        assert_eq!(wrote_store, Ok(5));
        assert_eq!(wrote_one, Ok(1));
        assert_eq!(zero, 0);
        assert_eq!(zero_in, 0);
        assert_eq!(missing, EBADF);
        assert_eq!(write_only, EBADF);
        assert_eq!(read_only, EBADF);
        assert_eq!(append, EINVAL);
        assert!(append_dirty.is_empty());
        assert_eq!(negative, EINVAL);
        assert_eq!(neg, -1);
        assert_eq!(huge, EINVAL);
        assert_eq!(overflow, EINVAL);
        assert_eq!(overflow_at, i64::MAX);
        assert_eq!(dir_off, ESPIPE);
        assert_eq!(dir_at, 0);
        assert_eq!(dir_null, EINVAL);
        assert_eq!(in_before, 0);
        assert_eq!(first, 2);
        assert_eq!(second, 2);
        assert_eq!(third, 2);
        assert_eq!(at, 6);
        assert_eq!(in_after, 4);
        assert_eq!(out_after, 6);
        assert_eq!(out_bytes.as_slice(), b"abcdef");
        assert_eq!(fourth, 0);
        assert_eq!(same, 3);
        assert_eq!(same_off, 3);
        assert_eq!(same_bytes.as_slice(), b"abcdef");
        assert_eq!(crossed, 2);
        assert_eq!(self_at, 3);
        assert_eq!(crossed_off, 6);
        assert_eq!(crossed_bytes.as_slice(), b"abcdbc");
        assert_eq!(gap, 2);
        assert_eq!(gap_off, 6);
        assert_eq!(gap_bytes.as_slice(), b"ab\0\0ab");
        assert_eq!(from_dirty, 5);
        assert_eq!(dirty_bytes.as_slice(), b"DIRTY");
        assert_eq!(big, EFBIG);
        assert_eq!(one_off, 0);
        assert_eq!(big_off, DIRTY_CAP as u64);
        assert!(big_bytes.is_empty());
        assert_eq!(closed, 0);
        assert_eq!(stored.as_deref(), Some(&b"abcdef"[..]));
        assert_eq!(source.as_deref(), Some(&b"abcdef"[..]));
        assert_eq!(store_kept.as_deref(), Some(&b"store"[..]));
        assert!(udp_ok);
        assert_eq!(udp_out, EDESTADDRREQ);
        assert_eq!(udp_in, EINVAL);
        assert_eq!(udp_espipe, ESPIPE);
        assert_eq!(udp_off, 0);
        assert!(ep_ok);
        assert_eq!(ep_out, EBADF);
        assert_eq!(ep_in, EBADF);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn sendfile_writes_a_pipe_and_rejects_its_input() {
        crate::serial_print!("test sendfile_writes_a_pipe_and_rejects_its_input... ");
        let wrote = crate::fs::write_canon("/sf-pipe", b"pqrs");
        let id = push_test_pipe(false, false);
        let mut ends = Fds::new(alloc::vec![
            Some(file_at("/sf-pipe", 2, 0)),
            Some(Fd::Pipe { id, writable: true }),
            Some(Fd::Pipe { id, writable: false }),
        ]);
        let mut off = 0i64;
        let espipe = sendfile_fds(&mut [&mut ends], 0, 0, 0, 2, Some(&mut off), 2);
        let zero_file = sendfile_fds(&mut [&mut ends], 0, 0, 0, 2, None, 0);
        let stream = sendfile_fds(&mut [&mut ends], 0, 0, 0, 2, None, 2);
        let read_end = sendfile_fds(&mut [&mut ends], 0, 2, 0, 0, None, 2);
        let n = sendfile_fds(&mut [&mut ends], 0, 1, 0, 0, None, 2);
        let mut got = [0u8; 2];
        let rn = pipe_read(id, &mut got);
        let off_after = fd_off(&ends, 0);
        let reader = ends[2].take().unwrap();
        let closed_r = finish_close(reader, 2, 0);
        let epipe = sendfile_fds(&mut [&mut ends], 0, 1, 0, 0, None, 2);
        let off_epipe = fd_off(&ends, 0);
        let writer = ends[1].take().unwrap();
        let closed_w = finish_close(writer, 1, 0);
        drop(ends);
        let wrote_con = crate::fs::write_canon("/sf-con", b".");
        let mut con = Fds::new(alloc::vec![
            Some(file_at("/sf-con", 2, 0)),
            Some(Fd::console(true)),
            Some(Fd::console(false)),
        ]);
        let con_n = sendfile_fds(&mut [&mut con], 0, 1, 0, 0, None, 1);
        let con_bad = sendfile_fds(&mut [&mut con], 0, 2, 0, 0, None, 1);
        let con_off = fd_off(&con, 0);
        drop(con);
        assert_eq!(wrote, Ok(4));
        assert_eq!(espipe, ESPIPE);
        assert_eq!(off, 0);
        assert_eq!(zero_file, EINVAL);
        assert_eq!(stream, EINVAL);
        assert_eq!(read_end, EBADF);
        assert_eq!(n, 2);
        assert_eq!(rn, 2);
        assert_eq!(&got, b"pq");
        assert_eq!(off_after, 2);
        assert_eq!(closed_r, 0);
        assert_eq!(epipe, EPIPE);
        assert_eq!(off_epipe, 2);
        assert_eq!(closed_w, 0);
        assert_eq!(wrote_con, Ok(1));
        assert_eq!(con_n, 1);
        assert_eq!(con_bad, EBADF);
        assert_eq!(con_off, 1);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn sendfile_copies_into_tcp() {
        crate::serial_print!("test sendfile_copies_into_tcp... ");
        let wrote = crate::fs::write_canon("/sf-tcp", b"ping");
        let listener = crate::net::tcp_open(true).expect("listen");
        crate::net::tcp_bind(listener, 0x7f00_0001, 19011).expect("bind");
        crate::net::tcp_listen(listener, 1).expect("listen");
        let client = crate::net::tcp_open(true).expect("client");
        crate::net::tcp_connect(client, 0x7f00_0001, 19011).expect("connect");
        let (accepted, _, _) = crate::net::tcp_accept(listener).expect("accept");
        let bare = crate::net::tcp_open(true).expect("bare");
        let mut fds = Fds::new(alloc::vec![
            Some(file_at("/sf-tcp", 2, 0)),
            Some(Fd::Tcp { id: client }),
            Some(Fd::Tcp { id: bare }),
            Some(file_at("/sf-tcp", 2, 0)),
        ]);
        let n = sendfile_fds(&mut [&mut fds], 0, 1, 0, 0, None, 4);
        let mut buf = [0u8; 4];
        let got = crate::net::tcp_recv(accepted, &mut buf);
        let off = fd_off(&fds, 0);
        // Конец файла — успех 0 и до сокета не доходит. Здесь байты ещё есть.
        let not_conn = sendfile_fds(&mut [&mut fds], 0, 2, 0, 3, None, 4);
        let off_bare = fd_off(&fds, 3);
        let mut at = 0i64;
        let espipe = sendfile_fds(&mut [&mut fds], 0, 0, 0, 1, Some(&mut at), 1);
        let no_read = sendfile_fds(&mut [&mut fds], 0, 0, 0, 1, None, 1);
        let client_fd = fds[1].take().unwrap();
        let closed_c = finish_close(client_fd, 1, 0);
        let bare_fd = fds[2].take().unwrap();
        let closed_b = finish_close(bare_fd, 2, 0);
        crate::net::tcp_close(accepted);
        crate::net::tcp_close(listener);
        drop(fds);
        let (rn, err) = match got {
            Ok((k, _, _)) => (k, 0),
            Err(e) => (0, e),
        };
        assert_eq!(wrote, Ok(4));
        assert_eq!(n, 4);
        assert_eq!(err, 0);
        assert_eq!(rn, 4);
        assert_eq!(&buf, b"ping");
        assert_eq!(off, 4);
        assert_eq!(not_conn, ENOTCONN);
        assert_eq!(off_bare, 0);
        assert_eq!(espipe, ESPIPE);
        assert_eq!(at, 0);
        assert_eq!(no_read, EINVAL);
        assert_eq!(closed_c, 0);
        assert_eq!(closed_b, 0);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn splice_rejects_len_flags_and_two_files() {
        crate::serial_print!("test splice_rejects_len_flags_and_two_files... ");
        let len0 = sys_splice(0, 0, 0, 0, 0, 0x10);
        let bad = sys_splice(0, 0, 0, 0, 1, 0x10);
        let no_task = sys_splice(0, 0, 0, 0, 1, 0);
        let mut fds = Fds::new(alloc::vec![
            Some(file_at("/sp-a", 2, 0)),
            Some(file_at("/sp-ro", 0, 0)),
            Some(file_at("/sp-wo", 1, 0)),
        ]);
        let len0_fds = splice_fds(&mut [&mut fds], 0, 9, None, 0, 9, None, 0, 0x10);
        let two = splice_fds(&mut [&mut fds], 0, 0, None, 0, 0, None, 4, 0);
        let rdonly = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 4, 0);
        let wronly = splice_fds(&mut [&mut fds], 0, 2, None, 0, 0, None, 4, 0);
        let missing_in = splice_fds(&mut [&mut fds], 0, 9, None, 0, 0, None, 4, 0);
        let missing_out = splice_fds(&mut [&mut fds], 0, 0, None, 0, 9, None, 4, 0);
        drop(fds);
        assert_eq!(len0, 0);
        assert_eq!(bad, EINVAL);
        assert_eq!(no_task, EPERM);
        assert_eq!(len0_fds, 0);
        assert_eq!(two, EINVAL);
        assert_eq!(rdonly, EBADF);
        assert_eq!(wronly, EBADF);
        assert_eq!(missing_in, EBADF);
        assert_eq!(missing_out, EBADF);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn splice_copies_a_file_through_a_pipe() {
        crate::serial_print!("test splice_copies_a_file_through_a_pipe... ");
        let id = push_test_pipe(false, false);
        let wrote = crate::fs::write_canon("/sp-in", b"abcdef");
        let mut fds = Fds::new(alloc::vec![
            Some(file_at("/sp-in", 2, 0)),
            Some(Fd::Pipe { id, writable: true }),
            Some(Fd::Pipe { id, writable: false }),
            Some(file_at("/sp-out", 2, 0)),
        ]);
        let hints = SPLICE_F_MOVE | SPLICE_F_MORE | SPLICE_F_GIFT;
        let n = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 4, hints);
        let off_in = fd_off(&fds, 0);
        let mut at_in = 4i64;
        let n2 = splice_fds(&mut [&mut fds], 0, 0, Some(&mut at_in), 0, 1, None, 2, 0);
        let off_in2 = fd_off(&fds, 0);
        let n3 = splice_fds(&mut [&mut fds], 0, 2, None, 0, 3, None, 4, 0);
        let off_out = fd_off(&fds, 3);
        let mut at_out = 4i64;
        let n4 = splice_fds(&mut [&mut fds], 0, 2, None, 0, 3, Some(&mut at_out), 2, 0);
        let off_out2 = fd_off(&fds, 3);
        let dirty = fd_bytes(&fds, 3);
        let mut stay = 6i64;
        let eof = splice_fds(&mut [&mut fds], 0, 0, Some(&mut stay), 0, 1, None, 2, 0);
        let out_fd = fds[3].take().unwrap();
        let closed = finish_close(out_fd, 3, 0);
        let stored = crate::fs::read_canon("/sp-out");
        let read_end = fds[2].take().unwrap();
        let write_end = fds[1].take().unwrap();
        let _ = finish_close(read_end, 2, 0);
        let _ = finish_close(write_end, 1, 0);
        drop(fds);
        assert_eq!(wrote, Ok(6));
        assert_eq!(n, 4);
        assert_eq!(off_in, 4);
        assert_eq!(n2, 2);
        assert_eq!(at_in, 6);
        assert_eq!(off_in2, 4);
        assert_eq!(n3, 4);
        assert_eq!(off_out, 4);
        assert_eq!(n4, 2);
        assert_eq!(at_out, 6);
        assert_eq!(off_out2, 4);
        assert_eq!(dirty, b"abcdef");
        assert_eq!(eof, 0);
        assert_eq!(stay, 6);
        assert_eq!(closed, 0);
        assert_eq!(stored.as_deref(), Some(&b"abcdef"[..]));
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn splice_rejects_append_offset_and_the_same_pipe() {
        crate::serial_print!("test splice_rejects_append_offset_and_the_same_pipe... ");
        let id = push_test_pipe(true, false);
        let wrote = crate::fs::write_canon("/sp-src", b"pq");
        let mut fds = Fds::new(alloc::vec![
            Some(file_at("/sp-src", 2, 0)),
            Some(Fd::Pipe { id, writable: true }),
            Some(Fd::Pipe { id, writable: false }),
            Some(file_append("/sp-app")),
            Some(file_at("/sp-dst", 2, 0)),
            Some(file_at("/sp-ro2", 0, 0)),
            Some(file_at("/sp-wo2", 1, 0)),
        ]);
        let n = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 2, 0);
        let off = fd_off(&fds, 0);
        let mut bad_in = -1i64;
        let espipe_in = splice_fds(&mut [&mut fds], 0, 2, Some(&mut bad_in), 0, 4, None, 1, 0);
        let mut bad_out = -1i64;
        let espipe_out = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, Some(&mut bad_out), 1, 0);
        let append = splice_fds(&mut [&mut fds], 0, 2, None, 0, 3, None, 2, 0);
        let same = splice_fds(&mut [&mut fds], 0, 2, None, 0, 1, None, 1, 0);
        let mut neg_at = -1i64;
        let neg = splice_fds(&mut [&mut fds], 0, 2, None, 0, 4, Some(&mut neg_at), 2, 0);
        let huge = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 1 << 63, 0);
        let off_huge = fd_off(&fds, 0);
        let mut overflow_at = i64::MAX;
        let overflow = splice_fds(
            &mut [&mut fds],
            0,
            0,
            Some(&mut overflow_at),
            0,
            1,
            None,
            2,
            0,
        );
        let rdonly = splice_fds(&mut [&mut fds], 0, 2, None, 0, 5, None, 1, 0);
        let wronly = splice_fds(&mut [&mut fds], 0, 6, None, 0, 1, None, 1, 0);
        let two = splice_fds(&mut [&mut fds], 0, 0, None, 0, 4, None, 1, 0);
        let mut got = [0u8; 2];
        let still = pipe_read(id, &mut got);
        let again = splice_fds(&mut [&mut fds], 0, 2, None, 0, 4, None, 1, 0);
        let read_end = fds[2].take().unwrap();
        let closed_r = finish_close(read_end, 2, 0);
        let epipe = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 1, 0);
        let write_end = fds[1].take().unwrap();
        let closed_w = finish_close(write_end, 1, 0);
        drop(fds);
        assert_eq!(wrote, Ok(2));
        assert_eq!(n, 2);
        assert_eq!(off, 2);
        assert_eq!(espipe_in, ESPIPE);
        assert_eq!(bad_in, -1);
        assert_eq!(espipe_out, ESPIPE);
        assert_eq!(bad_out, -1);
        assert_eq!(append, EINVAL);
        assert_eq!(same, EINVAL);
        assert_eq!(neg, EINVAL);
        assert_eq!(neg_at, -1);
        assert_eq!(huge, EINVAL);
        assert_eq!(off_huge, 2);
        assert_eq!(overflow, EINVAL);
        assert_eq!(overflow_at, i64::MAX);
        assert_eq!(rdonly, EBADF);
        assert_eq!(wronly, EBADF);
        assert_eq!(two, EINVAL);
        assert_eq!(still, 2);
        assert_eq!(&got, b"pq");
        assert_eq!(again, EAGAIN);
        assert_eq!(closed_r, 0);
        assert_eq!(epipe, EPIPE);
        assert_eq!(closed_w, 0);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn splice_copies_one_pipe_into_another() {
        crate::serial_print!("test splice_copies_one_pipe_into_another... ");
        let a = push_test_pipe(true, true);
        let b = push_test_pipe(true, true);
        let primed = pipe_write(a, b"xyz");
        let mut fds = Fds::new(alloc::vec![
            Some(Fd::Pipe { id: a, writable: false }),
            Some(Fd::Pipe { id: b, writable: true }),
            Some(Fd::Pipe { id: b, writable: false }),
            Some(Fd::Pipe { id: a, writable: true }),
        ]);
        let n = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 2, 0);
        let huge = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 1 << 63, 0);
        let mut xy = [0u8; 2];
        let rn = pipe_read(b, &mut xy);
        let mut zee = [0u8; 1];
        let rn2 = pipe_read(b, &mut zee);
        let again = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 4, 0);
        let same = splice_fds(&mut [&mut fds], 0, 0, None, 0, 3, None, 1, 0);
        let mut bad = 7i64;
        let espipe = splice_fds(&mut [&mut fds], 0, 0, Some(&mut bad), 0, 1, None, 1, 0);
        let read_b = fds[2].take().unwrap();
        let closed_rb = finish_close(read_b, 2, 0);
        let epipe = splice_fds(&mut [&mut fds], 0, 0, None, 0, 1, None, 1, 0);
        for slot in [0usize, 1, 3] {
            if let Some(obj) = fds[slot].take() {
                let _ = finish_close(obj, slot as u64, 0);
            }
        }
        drop(fds);
        assert_eq!(primed, 3);
        assert_eq!(n, 2);
        assert_eq!(huge, 1);
        assert_eq!(rn, 2);
        assert_eq!(&xy, b"xy");
        assert_eq!(rn2, 1);
        assert_eq!(zee[0], b'z');
        assert_eq!(again, EAGAIN);
        assert_eq!(same, EINVAL);
        assert_eq!(espipe, ESPIPE);
        assert_eq!(bad, 7);
        assert_eq!(closed_rb, 0);
        assert_eq!(epipe, EPIPE);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn splice_rejects_a_socket_console_and_directory() {
        crate::serial_print!("test splice_rejects_a_socket_console_and_directory... ");
        let id = push_test_pipe(true, true);
        let primed = pipe_write(id, b"xy");
        let wrote = crate::fs::write_canon("/sp-full", b"ab");
        let uid = crate::net::udp_open(false);
        let udp_ok = uid.is_ok();
        let ep = epoll_alloc();
        let ep_ok = ep.is_ok();
        let mut to_udp = 0u64;
        let mut to_con = 0u64;
        let mut from_con = 0u64;
        let mut from_dir = 0u64;
        let mut to_dir = 0u64;
        let mut to_ep = 0u64;
        let mut from_ep = 0u64;
        let mut from_udp = 0u64;
        let mut big = 0u64;
        let mut eof = 1u64;
        let mut full = 0u64;
        let mut off_full = 1u64;
        let mut got = [0u8; 2];
        let mut rn = 0u64;
        if let (Ok(udp), Ok(epid)) = (uid, ep) {
            let mut fds = Fds::new(alloc::vec![
                Some(Fd::Pipe { id, writable: false }),
                Some(Fd::Pipe { id, writable: true }),
                Some(Fd::Udp { id: udp }),
                Some(Fd::console(true)),
                Some(Fd::console(false)),
                Some(Fd::Dir {
                    prefix: "/".into(),
                    idx: 0,
                    nonblock: false,
                    ofd: fresh_ofd(),
                }),
                Some(Fd::Epoll { id: epid }),
                Some(file_at("/sp-big", 2, DIRTY_CAP as u64)),
                Some(file_at("/sp-empty", 2, 0)),
                Some(file_at("/sp-full", 2, 0)),
            ]);
            to_udp = splice_fds(&mut [&mut fds], 0, 0, None, 0, 2, None, 2, 0);
            to_con = splice_fds(&mut [&mut fds], 0, 0, None, 0, 3, None, 2, 0);
            from_con = splice_fds(&mut [&mut fds], 0, 4, None, 0, 1, None, 2, 0);
            from_dir = splice_fds(&mut [&mut fds], 0, 5, None, 0, 1, None, 2, 0);
            to_dir = splice_fds(&mut [&mut fds], 0, 0, None, 0, 5, None, 2, 0);
            to_ep = splice_fds(&mut [&mut fds], 0, 0, None, 0, 6, None, 2, 0);
            from_ep = splice_fds(&mut [&mut fds], 0, 6, None, 0, 1, None, 2, 0);
            from_udp = splice_fds(&mut [&mut fds], 0, 2, None, 0, 1, None, 2, 0);
            big = splice_fds(&mut [&mut fds], 0, 0, None, 0, 7, None, 2, 0);
            eof = splice_fds(&mut [&mut fds], 0, 8, None, 0, 1, None, 2, 0);
            rn = pipe_read(id, &mut got);
            {
                let mut pipes = PIPES.lock();
                pipes[id].as_mut().unwrap().len = PIPE_CAP;
            }
            full = splice_fds(&mut [&mut fds], 0, 9, None, 0, 1, None, 2, 0);
            off_full = fd_off(&fds, 9);
            {
                let mut pipes = PIPES.lock();
                pipes[id].as_mut().unwrap().len = 0;
            }
            for slot in 0..fds.len() {
                if let Some(obj) = fds[slot].take() {
                    let _ = finish_close(obj, slot as u64, 0);
                }
            }
            drop(fds);
        }
        assert!(udp_ok);
        assert!(ep_ok);
        assert_eq!(primed, 2);
        assert_eq!(wrote, Ok(2));
        assert_eq!(to_udp, EINVAL);
        assert_eq!(to_con, EINVAL);
        assert_eq!(from_con, EINVAL);
        assert_eq!(from_dir, EINVAL);
        assert_eq!(to_dir, EBADF);
        assert_eq!(to_ep, EBADF);
        assert_eq!(from_ep, EINVAL);
        assert_eq!(from_udp, EINVAL);
        assert_eq!(big, EFBIG);
        assert_eq!(eof, 0);
        assert_eq!(rn, 2);
        assert_eq!(&got, b"xy");
        assert_eq!(full, EAGAIN);
        assert_eq!(off_full, 0);
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn copy_file_range_copies_two_regular_files() {
        crate::serial_print!("test copy_file_range_copies_two_regular_files... ");
        // Без задачи номер не ищем: даже длина 0 и чужой флаг — EPERM.
        let no_task = sys_copy_file_range(0, 0, 0, 0, 0, 0);
        let no_task_flag = sys_copy_file_range(0, 0, 0, 0, 0, 1);
        let no_task_ptr = sys_copy_file_range(0, 0x1000, 1, 0x2000, 4, 0);

        let wrote_in = crate::fs::write_canon("/cfr-in", b"abcdef");
        let wrote_out = crate::fs::write_canon("/cfr-out", b"XYZW");
        let wrote_same = crate::fs::write_canon("/cfr-same", b"abcdefgh");
        let wrote_self = crate::fs::write_canon("/cfr-self", b"abcdefgh");
        let wrote_gap = crate::fs::write_canon("/cfr-gap", b"");
        let wrote_ab = crate::fs::write_canon("/cfr-ab", b"ab");
        let wrote_store = crate::fs::write_canon("/cfr-store", b"store");
        let wrote_from = crate::fs::write_canon("/cfr-fromd", b"");
        let wrote_big = crate::fs::write_canon("/cfr-big", b"");
        let wrote_huge = crate::fs::write_canon("/cfr-huge", b"wxyz");
        let wrote_short = crate::fs::write_canon("/cfr-short", b"");
        let wrote_eof = crate::fs::write_canon("/cfr-eof", b"abcd");
        let wrote_eofo = crate::fs::write_canon("/cfr-eofo", b"ZZ");
        let wrote_a = crate::fs::write_canon("/cfr-a", b"abcdefgh");
        let wrote_im = crate::fs::write_canon("/cfr-impl", b"pqrs");
        let wrote_imo = crate::fs::write_canon("/cfr-implo", b"");
        let wrote_exi = crate::fs::write_canon("/cfr-exin", b"abcdef");
        let wrote_exo = crate::fs::write_canon("/cfr-exout", b"XYZW");
        let wrote_q = crate::fs::write_canon("/cfr-q", b"Q");
        let wrote_missd = crate::fs::write_canon("/cfr-missd", b"");
        let wrote_tail = crate::fs::write_canon("/cfr-tail", b"wxyz");

        const IN: usize = 0;
        const OUT: usize = 1;
        const WO: usize = 2;
        const RO: usize = 3;
        const AP: usize = 4;
        const SAME: usize = 5;
        const SELF: usize = 6;
        const GAP: usize = 7;
        const AB: usize = 8;
        const STO: usize = 9;
        const FROM: usize = 10;
        const BIG: usize = 11;
        const HUGE: usize = 12;
        const SHORT: usize = 13;
        const EOFS: usize = 14;
        const EOFD: usize = 15;
        const LA: usize = 16;
        const LB: usize = 17;
        const IM: usize = 18;
        const IMO: usize = 19;
        const EXI: usize = 20;
        const EXO: usize = 21;
        const Q: usize = 22;
        const MISS: usize = 23;
        const MISD: usize = 24;
        const TAIL: usize = 25;
        const DIRN: usize = 26;

        let mut table = Fds::new(alloc::vec![
            Some(file_at("/cfr-in", 2, 0)),
            Some(file_at("/cfr-out", 2, 0)),
            Some(file_at("/cfr-in", 1, 0)),
            Some(file_at("/cfr-out", 0, 0)),
            Some(file_append("/cfr-out")),
            Some(file_at("/cfr-same", 2, 0)),
            Some(file_at("/cfr-self", 2, 0)),
            Some(file_at("/cfr-gap", 2, 0)),
            Some(file_at("/cfr-ab", 2, 0)),
            Some(file_with_dirty("/cfr-store", b"DIRTY!")),
            Some(file_at("/cfr-fromd", 2, 0)),
            Some(file_at("/cfr-big", 2, DIRTY_CAP as u64)),
            Some(file_at("/cfr-huge", 2, 0)),
            Some(file_at("/cfr-short", 2, (DIRTY_CAP - 2) as u64)),
            Some(file_at("/cfr-eof", 2, 4)),
            Some(file_at("/cfr-eofo", 2, 0)),
            Some(file_at("/cfr-a", 2, 0)),
            Some(file_at("/cfr-a", 2, 0)),
            Some(file_at("/cfr-impl", 2, 0)),
            Some(file_at("/cfr-implo", 2, 0)),
            Some(file_at("/cfr-exin", 2, 0)),
            Some(file_at("/cfr-exout", 2, 0)),
            Some(file_at("/cfr-q", 2, 0)),
            Some(file_at("/cfr-no-such", 2, 0)),
            Some(file_at("/cfr-missd", 2, 0)),
            Some(file_at("/cfr-tail", 2, 0)),
            Some(Fd::Dir {
                prefix: "/".into(),
                idx: 0,
                nonblock: false,
                ofd: fresh_ofd(),
            }),
        ]);

        let zero = copy_file_range_fds(&mut table, IN as u64, None, OUT as u64, None, 0, 0);
        let zero_in = fd_off(&table, IN);
        let zero_out = fd_off(&table, OUT);
        let zero_flag = copy_file_range_fds(&mut table, IN as u64, None, OUT as u64, None, 0, 1);
        let mut neg = -1i64;
        let neg_zero = copy_file_range_fds(
            &mut table,
            IN as u64,
            Some(&mut neg),
            OUT as u64,
            None,
            0,
            0,
        );
        let missing_in = copy_file_range_fds(&mut table, 40, None, OUT as u64, None, 2, 7);
        let missing_out = copy_file_range_fds(&mut table, IN as u64, None, 40, None, 2, 0);
        let wronly = copy_file_range_fds(&mut table, WO as u64, None, OUT as u64, None, 2, 0);
        let rdonly = copy_file_range_fds(&mut table, IN as u64, None, RO as u64, None, 2, 0);
        let append0 = copy_file_range_fds(&mut table, IN as u64, None, AP as u64, None, 0, 0);
        let append = copy_file_range_fds(&mut table, IN as u64, None, AP as u64, None, 2, 0);
        let append_bytes = fd_bytes(&table, AP);
        let same = copy_file_range_fds(&mut table, SAME as u64, None, SAME as u64, None, 4, 0);
        let same_off = fd_off(&table, SAME);
        let same_bytes = fd_bytes(&table, SAME);
        let mut ov = 1i64;
        let overflow = copy_file_range_fds(
            &mut table,
            IN as u64,
            Some(&mut ov),
            OUT as u64,
            None,
            u64::MAX,
            0,
        );
        let mut nrm = -1i64;
        let neg_wrap = copy_file_range_fds(
            &mut table,
            Q as u64,
            Some(&mut nrm),
            OUT as u64,
            None,
            1,
            0,
        );
        let efbig_eof = copy_file_range_fds(&mut table, EOFS as u64, None, BIG as u64, None, 4, 0);
        let eof_off = fd_off(&table, EOFS);
        let efbig = copy_file_range_fds(&mut table, Q as u64, None, BIG as u64, None, 1, 0);
        let q_off = fd_off(&table, Q);
        let big_off = fd_off(&table, BIG);
        let big_bytes = fd_bytes(&table, BIG);
        let mut ncap = -1i64;
        let efbig_neg = copy_file_range_fds(
            &mut table,
            Q as u64,
            Some(&mut ncap),
            BIG as u64,
            None,
            0,
            0,
        );
        let dir_flag = copy_file_range_fds(&mut table, IN as u64, None, DIRN as u64, None, 1, 1);
        let dir_out = copy_file_range_fds(&mut table, IN as u64, None, DIRN as u64, None, 1, 0);
        let dir_in = copy_file_range_fds(&mut table, DIRN as u64, None, OUT as u64, None, 1, 0);
        let absent = copy_file_range_fds(&mut table, MISS as u64, None, MISD as u64, None, 4, 0);
        let absent_off = fd_off(&table, MISS);
        let absent_bytes = fd_bytes(&table, MISD);
        let mut at_max = i64::MAX;
        let at_end = copy_file_range_fds(
            &mut table,
            IN as u64,
            Some(&mut at_max),
            MISD as u64,
            None,
            1,
            0,
        );
        let mut eof_in = 4i64;
        let mut eof_out = 0i64;
        let eof = copy_file_range_fds(
            &mut table,
            EOFS as u64,
            Some(&mut eof_in),
            EOFD as u64,
            Some(&mut eof_out),
            2,
            0,
        );
        let eof_dst = fd_bytes(&table, EOFD);
        // Два описания одного пути. Без тома ключ — сам путь, на ext2 — inode.
        let mut link_bad_in = 0i64;
        let mut link_bad_out = 2i64;
        let link_overlap = copy_file_range_fds(
            &mut table,
            LA as u64,
            Some(&mut link_bad_in),
            LB as u64,
            Some(&mut link_bad_out),
            4,
            0,
        );

        let first = copy_file_range_fds(&mut table, IN as u64, None, OUT as u64, None, 2, 0);
        let off_in1 = fd_off(&table, IN);
        let off_out1 = fd_off(&table, OUT);
        let second = copy_file_range_fds(&mut table, IN as u64, None, OUT as u64, None, 2, 0);
        let off_in2 = fd_off(&table, IN);
        let off_out2 = fd_off(&table, OUT);
        let out_bytes = fd_bytes(&table, OUT);
        let mut ex_in = 1i64;
        let mut ex_out = 2i64;
        let explicit = copy_file_range_fds(
            &mut table,
            EXI as u64,
            Some(&mut ex_in),
            EXO as u64,
            Some(&mut ex_out),
            2,
            0,
        );
        let ex_off_in = fd_off(&table, EXI);
        let ex_off_out = fd_off(&table, EXO);
        let ex_bytes = fd_bytes(&table, EXO);
        let mut self_in = 0i64;
        let mut self_out = 4i64;
        let crossed = copy_file_range_fds(
            &mut table,
            SELF as u64,
            Some(&mut self_in),
            SELF as u64,
            Some(&mut self_out),
            4,
            0,
        );
        let self_off = fd_off(&table, SELF);
        let self_bytes = fd_bytes(&table, SELF);
        let mut huge_in = 0i64;
        let mut huge_out = 4i64;
        let huge = copy_file_range_fds(
            &mut table,
            HUGE as u64,
            Some(&mut huge_in),
            HUGE as u64,
            Some(&mut huge_out),
            1u64 << 63,
            0,
        );
        let huge_off = fd_off(&table, HUGE);
        let huge_bytes = fd_bytes(&table, HUGE);
        let mut gap_in = 0i64;
        let mut gap_out = 4i64;
        let gap = copy_file_range_fds(
            &mut table,
            AB as u64,
            Some(&mut gap_in),
            GAP as u64,
            Some(&mut gap_out),
            2,
            0,
        );
        let gap_off = fd_off(&table, GAP);
        let gap_bytes = fd_bytes(&table, GAP);
        let from_dirty = copy_file_range_fds(&mut table, STO as u64, None, FROM as u64, None, 8, 0);
        let dirty_src = fd_bytes(&table, STO);
        let dirty_dst = fd_bytes(&table, FROM);
        let mut im_out = 0i64;
        let one = copy_file_range_fds(
            &mut table,
            IM as u64,
            None,
            IMO as u64,
            Some(&mut im_out),
            2,
            0,
        );
        let im_off = fd_off(&table, IM);
        let imo_off = fd_off(&table, IMO);
        let im_bytes = fd_bytes(&table, IMO);
        let mut link_in = 0i64;
        let mut link_out = 4i64;
        let link_copy = copy_file_range_fds(
            &mut table,
            LA as u64,
            Some(&mut link_in),
            LB as u64,
            Some(&mut link_out),
            4,
            0,
        );
        let link_off_a = fd_off(&table, LA);
        let link_off_b = fd_off(&table, LB);
        let link_dirty = fd_bytes(&table, LB);
        let link_store_before = crate::fs::read_canon("/cfr-a");
        let mut short_in = 0i64;
        let mut short_out = (DIRTY_CAP - 2) as i64;
        let short_n = copy_file_range_fds(
            &mut table,
            TAIL as u64,
            Some(&mut short_in),
            SHORT as u64,
            Some(&mut short_out),
            4,
            0,
        );
        let short_fd = fd_off(&table, SHORT);
        let (short_len, short_tail) = match table.get(SHORT).and_then(|s| s.as_ref()) {
            Some(Fd::File {
                dirty: Some(data), ..
            }) => {
                let n = data.len();
                let tail = if n >= 2 {
                    [data[n - 2], data[n - 1]]
                } else {
                    [0, 0]
                };
                (n, tail)
            }
            _ => (0, [0, 0]),
        };

        let out_fd = table[OUT].take().unwrap();
        let closed_out = finish_close(out_fd, OUT as u64, 0);
        let from_fd = table[FROM].take().unwrap();
        let closed_from = finish_close(from_fd, FROM as u64, 0);
        let link_fd = table[LB].take().unwrap();
        let closed_link = finish_close(link_fd, LB as u64, 0);
        drop(table);

        let stored_out = crate::fs::read_canon("/cfr-out");
        let stored_in = crate::fs::read_canon("/cfr-in");
        let stored_src = crate::fs::read_canon("/cfr-store");
        let stored_from = crate::fs::read_canon("/cfr-fromd");
        let stored_a = crate::fs::read_canon("/cfr-a");

        assert_eq!(no_task, EPERM);
        assert_eq!(no_task_flag, EPERM);
        assert_eq!(no_task_ptr, EPERM);
        assert_eq!(wrote_in, Ok(6));
        assert_eq!(wrote_out, Ok(4));
        assert_eq!(wrote_same, Ok(8));
        assert_eq!(wrote_self, Ok(8));
        assert_eq!(wrote_gap, Ok(0));
        assert_eq!(wrote_ab, Ok(2));
        assert_eq!(wrote_store, Ok(5));
        assert_eq!(wrote_from, Ok(0));
        assert_eq!(wrote_big, Ok(0));
        assert_eq!(wrote_huge, Ok(4));
        assert_eq!(wrote_short, Ok(0));
        assert_eq!(wrote_eof, Ok(4));
        assert_eq!(wrote_eofo, Ok(2));
        assert_eq!(wrote_a, Ok(8));
        assert_eq!(wrote_im, Ok(4));
        assert_eq!(wrote_imo, Ok(0));
        assert_eq!(wrote_exi, Ok(6));
        assert_eq!(wrote_exo, Ok(4));
        assert_eq!(wrote_q, Ok(1));
        assert_eq!(wrote_missd, Ok(0));
        assert_eq!(wrote_tail, Ok(4));
        assert_eq!(zero, 0);
        assert_eq!(zero_in, 0);
        assert_eq!(zero_out, 0);
        assert_eq!(zero_flag, EINVAL);
        assert_eq!(neg_zero, EINVAL);
        assert_eq!(neg, -1);
        assert_eq!(missing_in, EBADF);
        assert_eq!(missing_out, EBADF);
        assert_eq!(wronly, EBADF);
        assert_eq!(rdonly, EBADF);
        assert_eq!(append0, EBADF);
        assert_eq!(append, EBADF);
        assert!(append_bytes.is_empty());
        assert_eq!(same, EINVAL);
        assert_eq!(same_off, 0);
        assert!(same_bytes.is_empty());
        assert_eq!(overflow, EOVERFLOW);
        assert_eq!(ov, 1);
        assert_eq!(neg_wrap, EOVERFLOW);
        assert_eq!(nrm, -1);
        assert_eq!(efbig_eof, EFBIG);
        assert_eq!(eof_off, 4);
        assert_eq!(efbig, EFBIG);
        assert_eq!(q_off, 0);
        assert_eq!(big_off, DIRTY_CAP as u64);
        assert!(big_bytes.is_empty());
        assert_eq!(efbig_neg, EFBIG);
        assert_eq!(ncap, -1);
        assert_eq!(dir_flag, EINVAL);
        assert_eq!(dir_out, EISDIR);
        assert_eq!(dir_in, EISDIR);
        assert_eq!(absent, 0);
        assert_eq!(absent_off, 0);
        assert!(absent_bytes.is_empty());
        assert_eq!(at_end, 0);
        assert_eq!(at_max, i64::MAX);
        assert_eq!(eof, 0);
        assert_eq!(eof_in, 4);
        assert_eq!(eof_out, 0);
        assert!(eof_dst.is_empty());
        assert_eq!(link_overlap, EINVAL);
        assert_eq!(link_bad_in, 0);
        assert_eq!(link_bad_out, 2);
        assert_eq!(first, 2);
        assert_eq!(off_in1, 2);
        assert_eq!(off_out1, 2);
        assert_eq!(second, 2);
        assert_eq!(off_in2, 4);
        assert_eq!(off_out2, 4);
        assert_eq!(out_bytes.as_slice(), b"abcd");
        assert_eq!(explicit, 2);
        assert_eq!(ex_in, 3);
        assert_eq!(ex_out, 4);
        assert_eq!(ex_off_in, 0);
        assert_eq!(ex_off_out, 0);
        assert_eq!(ex_bytes.as_slice(), b"XYbc");
        assert_eq!(crossed, 4);
        assert_eq!(self_in, 4);
        assert_eq!(self_out, 8);
        assert_eq!(self_off, 0);
        assert_eq!(self_bytes.as_slice(), b"abcdabcd");
        assert_eq!(huge, 4);
        assert_eq!(huge_in, 4);
        assert_eq!(huge_out, 8);
        assert_eq!(huge_off, 0);
        assert_eq!(huge_bytes.as_slice(), b"wxyzwxyz");
        assert_eq!(gap, 2);
        assert_eq!(gap_in, 2);
        assert_eq!(gap_out, 6);
        assert_eq!(gap_off, 0);
        assert_eq!(gap_bytes.as_slice(), b"\0\0\0\0ab");
        assert_eq!(from_dirty, 6);
        assert_eq!(dirty_src.as_slice(), b"DIRTY!");
        assert_eq!(dirty_dst.as_slice(), b"DIRTY!");
        assert_eq!(one, 2);
        assert_eq!(im_off, 2);
        assert_eq!(imo_off, 0);
        assert_eq!(im_out, 2);
        assert_eq!(im_bytes.as_slice(), b"pq");
        assert_eq!(link_copy, 4);
        assert_eq!(link_in, 4);
        assert_eq!(link_out, 8);
        assert_eq!(link_off_a, 0);
        assert_eq!(link_off_b, 0);
        assert_eq!(link_dirty.as_slice(), b"abcdabcd");
        assert_eq!(link_store_before.as_deref(), Some(&b"abcdefgh"[..]));
        assert_eq!(short_n, 2);
        assert_eq!(short_in, 2);
        assert_eq!(short_out, DIRTY_CAP as i64);
        assert_eq!(short_fd, (DIRTY_CAP - 2) as u64);
        assert_eq!(short_len, DIRTY_CAP);
        assert_eq!(short_tail, [b'w', b'x']);
        assert_eq!(closed_out, 0);
        assert_eq!(closed_from, 0);
        assert_eq!(closed_link, 0);
        assert_eq!(stored_out.as_deref(), Some(&b"abcd"[..]));
        assert_eq!(stored_in.as_deref(), Some(&b"abcdef"[..]));
        assert_eq!(stored_src.as_deref(), Some(&b"store"[..]));
        assert_eq!(stored_from.as_deref(), Some(&b"DIRTY!"[..]));
        assert_eq!(stored_a.as_deref(), Some(&b"abcdabcd"[..]));
        crate::serial_println!("[ok]");
    }

    #[test_case]
    fn copy_file_range_rejects_nonregular() {
        crate::serial_print!("test copy_file_range_rejects_nonregular... ");
        let id = push_test_pipe(true, true);
        let primed = pipe_write(id, b"xy");
        let wrote = crate::fs::write_canon("/cfr-reg", b"ab");
        let uid = crate::net::udp_open(false);
        let ep = epoll_alloc();
        let udp_ok = uid.is_ok();
        let ep_ok = ep.is_ok();
        let mut pipe_file = 0u64;
        let mut file_pipe = 0u64;
        let mut dir_pipe = 0u64;
        let mut pipe_dir = 0u64;
        let mut dir_file = 0u64;
        let mut file_dir = 0u64;
        let mut udp_file = 0u64;
        let mut file_udp = 0u64;
        let mut file_con = 0u64;
        let mut con_file = 0u64;
        let mut ep_file = 0u64;
        let mut file_ep = 0u64;
        let mut pipe_flag = 0u64;
        let mut pipe_zero = 0u64;
        let mut dir_zero = 0u64;
        let mut dir_flag = 0u64;
        let mut got = [0u8; 2];
        let mut rn = 0u64;
        if let (Ok(udp), Ok(epid)) = (uid, ep) {
            let mut fds = Fds::new(alloc::vec![
                Some(Fd::Pipe { id, writable: false }),
                Some(Fd::Pipe { id, writable: true }),
                Some(file_at("/cfr-reg", 2, 0)),
                Some(Fd::Dir {
                    prefix: "/".into(),
                    idx: 0,
                    nonblock: false,
                    ofd: fresh_ofd(),
                }),
                Some(Fd::Udp { id: udp }),
                Some(Fd::console(true)),
                Some(Fd::Epoll { id: epid }),
            ]);
            pipe_file = copy_file_range_fds(&mut fds, 0, None, 2, None, 2, 0);
            file_pipe = copy_file_range_fds(&mut fds, 2, None, 1, None, 2, 0);
            dir_pipe = copy_file_range_fds(&mut fds, 3, None, 1, None, 2, 0);
            pipe_dir = copy_file_range_fds(&mut fds, 0, None, 3, None, 2, 0);
            dir_file = copy_file_range_fds(&mut fds, 3, None, 2, None, 2, 0);
            file_dir = copy_file_range_fds(&mut fds, 2, None, 3, None, 2, 0);
            udp_file = copy_file_range_fds(&mut fds, 4, None, 2, None, 2, 0);
            file_udp = copy_file_range_fds(&mut fds, 2, None, 4, None, 2, 0);
            file_con = copy_file_range_fds(&mut fds, 2, None, 5, None, 2, 0);
            con_file = copy_file_range_fds(&mut fds, 5, None, 2, None, 2, 0);
            ep_file = copy_file_range_fds(&mut fds, 6, None, 2, None, 2, 0);
            file_ep = copy_file_range_fds(&mut fds, 2, None, 6, None, 2, 0);
            pipe_flag = copy_file_range_fds(&mut fds, 0, None, 2, None, 2, 1);
            pipe_zero = copy_file_range_fds(&mut fds, 0, None, 2, None, 0, 0);
            dir_zero = copy_file_range_fds(&mut fds, 3, None, 2, None, 0, 0);
            dir_flag = copy_file_range_fds(&mut fds, 3, None, 2, None, 1, 1);
            rn = pipe_read(id, &mut got);
            for slot in 0..fds.len() {
                if let Some(obj) = fds[slot].take() {
                    let _ = finish_close(obj, slot as u64, 0);
                }
            }
            drop(fds);
        }
        assert!(udp_ok);
        assert!(ep_ok);
        assert_eq!(primed, 2);
        assert_eq!(wrote, Ok(2));
        assert_eq!(pipe_file, EINVAL);
        assert_eq!(file_pipe, EINVAL);
        assert_eq!(dir_pipe, EISDIR);
        assert_eq!(pipe_dir, EISDIR);
        assert_eq!(dir_file, EISDIR);
        assert_eq!(file_dir, EISDIR);
        assert_eq!(udp_file, EINVAL);
        assert_eq!(file_udp, EINVAL);
        assert_eq!(file_con, EINVAL);
        assert_eq!(con_file, EINVAL);
        assert_eq!(ep_file, EINVAL);
        assert_eq!(file_ep, EINVAL);
        assert_eq!(pipe_flag, EINVAL);
        assert_eq!(pipe_zero, EINVAL);
        assert_eq!(dir_zero, EISDIR);
        assert_eq!(dir_flag, EINVAL);
        assert_eq!(rn, 2);
        assert_eq!(&got, b"xy");
        crate::serial_println!("[ok]");
    }
}
