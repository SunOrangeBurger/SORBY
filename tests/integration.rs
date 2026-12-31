//! End-to-end tests. Each one plays a program trying to get at something it
//! shouldn't.
//!
//! The isolation tests need a system that allows user namespaces, plus
//! python3. The limit tests are ignored by default because they also need
//! cgroups v2 with systemd or root:
//!
//!   cargo test -- --include-ignored

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn sorby(options: &[&str], command: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sorby"));
    cmd.arg("run").args(options).arg("--").args(command);
    cmd
}

fn run(options: &[&str], command: &[&str]) -> Output {
    let options: Vec<&str> = ["--no-limits"].iter().chain(options).copied().collect();
    sorby(&options, command).output().expect("failed to start sorby")
}

fn sh(options: &[&str], script: &str) -> String {
    let output = run(options, &["/bin/sh", "-c", script]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("sorby:"), "sorby failed: {stderr}");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn python(options: &[&str], script: &str) -> String {
    let output = run(options, &["python3", "-c", script]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// A folder in the build directory, since the box replaces /tmp.
fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::canonicalize(dir).unwrap()
}

#[test]
fn sees_only_its_own_processes_and_hostname() {
    let pids = sh(&[], "cd /proc; echo [0-9]*");
    assert!(pids.split(' ').count() <= 2 && pids.starts_with('1'), "saw processes {pids}");
    assert_eq!(sh(&[], "cat /proc/sys/kernel/hostname"), "isolated-box");
}

#[test]
fn passes_exit_codes_through() {
    assert_eq!(run(&[], &["/bin/sh", "-c", "exit 7"]).status.code(), Some(7));
    assert_eq!(run(&[], &["/bin/sh", "-c", "kill -9 $$"]).status.code(), Some(137));
    assert_eq!(run(&[], &["no-such-program"]).status.code(), Some(127));
}

#[test]
fn environment_does_not_leak() {
    let output = sorby(&["--no-limits", "--env", "WANTED"], &["/bin/sh", "-c", "env; tr '\\0' '\\n' < /proc/1/environ"])
        .env("API_KEY", "secret-value")
        .env("WANTED", "yes")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("WANTED=yes"));
    assert!(!stdout.contains("secret-value"), "{stdout}");
}

#[test]
fn host_files_are_hidden_or_read_only() {
    let dir = scratch("hidden");
    fs::write(dir.join("private"), "private").unwrap();
    let path = dir.join("private");
    assert_eq!(sh(&[], &format!("cat {} 2>/dev/null || echo hidden", path.display())), "hidden");
    assert_eq!(sh(&[], "touch /usr/sorby-was-here 2>/dev/null || echo refused"), "refused");
    assert_eq!(sh(&[], "ls /etc/shadow /sys /run/* 2>/dev/null; echo done"), "done");
}

#[test]
fn shares_give_exactly_the_access_asked_for() {
    let dir = scratch("shares");
    for name in ["ro", "rw"] {
        fs::create_dir(dir.join(name)).unwrap();
        fs::write(dir.join(name).join("file"), "before").unwrap();
    }
    let (ro, rw) = (dir.join("ro"), dir.join("rw"));
    let (ro, rw) = (ro.to_str().unwrap(), rw.to_str().unwrap());
    let script = format!("cat {ro}/file; echo after > {ro}/file; echo after > {rw}/file");
    let out = sh(&["--ro", ro, "--rw", rw], &format!("{{ {script}; }} 2>/dev/null"));
    assert_eq!(out, "before");
    assert_eq!(fs::read_to_string(dir.join("ro/file")).unwrap(), "before");
    assert_eq!(fs::read_to_string(dir.join("rw/file")).unwrap(), "after\n");

    // A writable folder inside a read-only one.
    fs::create_dir(dir.join("ro/out")).unwrap();
    sh(&["--rw", &format!("{ro}/out"), "--ro", ro], &format!("echo hi > {ro}/out/new"));
    assert!(dir.join("ro/out/new").exists());
}

#[test]
fn a_shared_unix_socket_reaches_a_host_service() {
    use std::io::{Read, Write};
    let path = scratch("socket").join("s");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let service = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut hello = [0; 5];
        stream.read_exact(&mut hello).unwrap();
        stream.write_all(&hello).unwrap();
    });
    let path = path.to_str().unwrap();
    let script = format!("
import socket
s = socket.socket(socket.AF_UNIX); s.connect('{path}'); s.sendall(b'hello'); print(s.recv(5).decode())");
    assert_eq!(python(&["--rw", path], &script), "hello");
    service.join().unwrap();
}

#[test]
fn refuses_shares_that_would_undo_the_box() {
    for path in ["/", "/proc", "/sys", "/dev/null"] {
        assert_eq!(run(&["--ro", path], &["true"]).status.code(), Some(125), "{path}");
    }
}

#[test]
fn runs_a_program_from_the_current_folder() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("local-program");
    fs::write(dir.join("app"), "#!/bin/sh\necho ran; ls").unwrap();
    fs::set_permissions(dir.join("app"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(dir.join("neighbour"), "").unwrap();
    let output = sorby(&["--no-limits"], &["./app"]).current_dir(&dir).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout), "ran\napp\n");
}

#[test]
fn network_is_off_except_its_own_loopback() {
    let script = "
import socket
print(sorted(n for _, n in socket.if_nameindex() if n == 'lo' or n.startswith(('e', 'w'))))
s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen()
socket.create_connection(s.getsockname(), 2); print('loopback')
try: socket.create_connection(('1.1.1.1', 443), 2); print('internet')
except OSError as e: print(e.strerror)
";
    assert_eq!(python(&[], script), "['lo']\nloopback\nNetwork is unreachable");
}

/// Runs python behind the wall. Returns its output, SORBY's own messages, and
/// the wall's log.
fn walled(dir: &Path, options: &[&str], script: &str) -> (Output, String, String) {
    let policy = dir.join("policy.toml");
    fs::write(&policy, "[zone.agent]\nallow = ['localhost:443']").unwrap();
    let mut all = vec!["--wall", policy.to_str().unwrap()];
    all.extend(options);
    let output = sorby(&all, &["python3", "-c", script]).env("XDG_STATE_HOME", dir).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let logs = fs::read_dir(dir.join("sorby/wall")).into_iter().flatten();
    let log = logs.map(|f| fs::read_to_string(f.unwrap().path()).unwrap()).collect();
    (output, stderr, log)
}

#[test]
fn a_walled_box_has_no_other_way_out() {
    // A service on this machine that the box must not reach, even though the
    // policy allows its name.
    let service = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    service.set_nonblocking(true).unwrap();
    let port = service.local_addr().unwrap().port();
    let script = format!("
import os, socket, urllib.request, urllib.error
def ask(url):
    try: urllib.request.urlopen(url, timeout=5); print('REACHED', url)
    except OSError as e: print(e)
def refused(f, *args):
    try: f(*args); print('ALLOWED', args)
    except OSError: pass
ask('https://huggingface.co/')
ask('http://example.com/data')
wall = socket.create_connection(('127.0.0.1', 3128))
wall.sendall(b'CONNECT localhost:443 HTTP/1.1\\r\\n\\r\\n'); print(wall.makefile().readline())
refused(socket.create_connection, ('1.1.1.1', 443), 2)
refused(socket.create_connection, ('127.0.0.1', {port}), 2)
refused(socket.socket, socket.AF_UNIX, socket.SOCK_STREAM)
refused(socket.socketpair, socket.AF_UNIX, socket.SOCK_DGRAM)
socket.socketpair(); print('pairs work')
");
    let (output, stderr, log) = walled(&scratch("walled"), &["--no-limits"], &script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stdout.matches("403 Blocked by the Blackwall").count(), 2, "{stdout}");
    assert!(stdout.contains("HTTP Error 403"), "{stdout}");
    assert!(stdout.contains("pairs work") && !stdout.contains("REACHED") && !stdout.contains("ALLOWED"), "{stdout}");
    assert!(service.accept().is_err(), "the box reached a service on this machine");

    // Three at the gate, and the direct connection to 1.1.1.1.
    assert!(stderr.contains("the wall blocked 4 attempts"), "{stderr}");
    for target in ["huggingface.co:443", "http://example.com/data", "localhost:443"] {
        assert!(log.contains(&format!(r#""verdict":"denied","target":"{target}""#)), "{target} not in {log}");
    }
}

#[test]
fn attempts_to_skip_the_wall_are_logged() {
    let script = "
import socket, struct
def fails(f, *args):
    try: f(*args); print('ALLOWED', args)
    except OSError: pass
udp = lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
fails(socket.create_connection, ('203.0.113.1', 22), 2)
fails(udp().sendto, b'x', ('203.0.113.3', 53))
fails(udp().sendmsg, [b'x'], [], 0, ('203.0.113.4', 53))
fails(socket.getaddrinfo, 'lookup.example.com', 443)

# The box's own loopback is its own business, and has to keep working.
socket.gethostbyname(socket.gethostname())
a, b = udp(), udp()
b.bind(('127.0.0.1', 0))
a.sendto(b'1', b.getsockname()); a.sendmsg([b'2'], [], 0, b.getsockname())
a.connect(b.getsockname()); a.send(b'3'); a.sendmsg([b'4'])
print(b''.join(b.recv(9) for _ in range(4)).decode())
";
    let (output, stderr, log) = walled(&scratch("skip"), &["--no-limits"], script);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "1234\n", "{stderr}");
    for target in ["203.0.113.1:22", "203.0.113.3:53", "203.0.113.4:53", "lookup.example.com"] {
        assert_eq!(log.matches(&format!(r#""target":"{target}""#)).count(), 1, "{target} in {log}");
    }
    assert!(stderr.contains("the wall blocked 4 attempts"), "{stderr}{log}");
}

#[test]
fn refuses_options_that_would_undo_the_wall() {
    let dir = scratch("undo");
    for options in [["--net", "host"], ["--zone", "missing"], ["--rw", dir.to_str().unwrap()]] {
        let (output, stderr, _) = walled(&dir, &["--no-limits", options[0], options[1]], "print('ran')");
        assert_eq!(output.status.code(), Some(125), "{options:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{options:?} ran anyway");
    }
}

#[test]
fn has_no_privileges_even_as_root_inside() {
    let status = "grep -E '^(CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/self/status | tr -d '\\t'";
    let none = "0000000000000000";
    let expected = format!("CapPrm:{none}\nCapEff:{none}\nCapBnd:{none}\nNoNewPrivs:1\nSeccomp:2");
    assert_eq!(sh(&[], status), expected);
    let rootfs = make_rootfs("privileges");
    assert_eq!(sh(&["--rootfs", rootfs.to_str().unwrap()], &format!("id -u; {status}")), format!("0\n{expected}"));
}

#[test]
fn dangerous_system_calls_are_refused() {
    let script = "
import ctypes, errno, os, platform, fcntl, socket
libc = ctypes.CDLL(None, use_errno=True)
x86 = platform.machine() == 'x86_64'
def call(name, nr, *args):
    ctypes.set_errno(0)
    if libc.syscall(ctypes.c_long(nr), *[ctypes.c_long(a) for a in args]) != -1: print(name, 'WORKED')
    else: print(name, errno.errorcode[ctypes.get_errno()])
call('unshare', 272 if x86 else 97, 0x10000000)
call('clone', 56 if x86 else 220, 0x10000000 | 17, 0, 0, 0, 0)
call('clone3', 435, 0, 0)
call('ptrace', 101 if x86 else 117, 0, 0, 0, 0)
call('bpf', 321 if x86 else 280, 0, 0, 0)
call('io_uring', 425, 1, 0)
call('keyctl', 250 if x86 else 219, 0, -3, 0)
call('future', 9999)
if x86: call('x32', 0x40000000 | 39)
else: print('x32 ENOSYS')
try: fcntl.ioctl(0, 0x5412, b'x'); print('TIOCSTI WORKED')
except OSError as e: print('TIOCSTI', errno.errorcode[e.errno])
try: socket.socket(40, socket.SOCK_STREAM); print('vsock WORKED')
except OSError as e: print('vsock', errno.errorcode[e.errno])
";
    let expected = "unshare EPERM\nclone EPERM\nclone3 ENOSYS\nptrace EPERM\nbpf EPERM\nio_uring EPERM\n\
                    keyctl EPERM\nfuture ENOSYS\nx32 ENOSYS\nTIOCSTI EPERM\nvsock EAFNOSUPPORT";
    assert_eq!(python(&[], script), expected);
}

#[test]
fn killing_its_process_group_does_not_reach_the_host() {
    // The outer shell shares SORBY's process group, and must survive.
    let script = format!("{} run --no-limits -- /bin/sh -c 'kill -9 0'; echo survived", env!("CARGO_BIN_EXE_sorby"));
    let output = Command::new("/bin/sh").args(["-c", &script]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout), "survived\n");
}

#[test]
fn open_files_are_not_inherited() {
    let script = format!("{} run --no-limits -- /bin/sh -c 'echo /proc/self/fd/*' 7</etc/hostname", env!("CARGO_BIN_EXE_sorby"));
    let output = Command::new("/bin/sh").args(["-c", &script]).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("fd/7"), "{stdout}");
}

#[test]
fn the_box_dies_with_sorby() {
    for signal in ["-TERM", "-KILL"] {
        let dir = scratch(&format!("dies{signal}"));
        let path = dir.to_str().unwrap();
        // Touches a file ten times a second for as long as it lives.
        let script = format!("while :; do echo x >> {path}/alive; sleep 0.1; done");
        let mut child = sorby(&["--no-limits", "--rw", path], &["/bin/sh", "-c", &script])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let alive = dir.join("alive");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !alive.exists() {
            assert!(Instant::now() < deadline, "the box never started");
            std::thread::sleep(Duration::from_millis(20));
        }
        Command::new("kill").args([signal, &child.id().to_string()]).status().unwrap();
        child.wait().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let size = fs::metadata(&alive).unwrap().len();
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(fs::metadata(&alive).unwrap().len(), size, "still running after {signal}");
    }
}

#[test]
fn throwaway_disk_is_capped() {
    let out = sh(&["--disk", "4M"], "head -c 20000000 /dev/zero > /tmp/big 2>/dev/null; wc -c < /tmp/big");
    let size: u64 = out.parse().unwrap();
    assert!(size > 0 && size <= 4 << 20, "wrote {size} bytes");
}

/// A small rootfs that borrows the host's programs through symlinks to --ro shares.
fn make_rootfs(name: &str) -> PathBuf {
    let dir = scratch(name);
    let script = "
        cd \"$0\" && mkdir -p bin etc && echo original > etc/file
        for tool in sh id grep tr cat; do
            tool=$(command -v $tool); cp -L $tool bin/
            for lib in $(ldd $tool | grep -o '/[^ ]*'); do mkdir -p .$(dirname $lib); cp -L $lib .$lib; done
        done";
    assert!(Command::new("/bin/sh").args(["-c", script]).arg(&dir).status().unwrap().success());
    dir
}

#[test]
fn rootfs_changes_are_thrown_away_unless_persisted() {
    let rootfs = make_rootfs("rootfs");
    let path = rootfs.to_str().unwrap();
    let script = "echo changed > /etc/file; cat /etc/file";
    assert_eq!(sh(&["--rootfs", path], script), "changed");
    assert_eq!(fs::read_to_string(rootfs.join("etc/file")).unwrap(), "original\n");
    assert_eq!(sh(&["--rootfs", path, "--persist"], script), "changed");
    assert_eq!(fs::read_to_string(rootfs.join("etc/file")).unwrap(), "changed\n");
}

#[test]
fn a_rootfs_cannot_redirect_setup_onto_the_host() {
    let rootfs = make_rootfs("evil-rootfs");
    let victim = scratch("evil-victim");
    let _ = fs::remove_dir(rootfs.join("dev"));
    std::os::unix::fs::symlink(format!("/old{}", victim.display()), rootfs.join("dev")).unwrap();
    let output = run(&["--rootfs", rootfs.to_str().unwrap(), "--persist"], &["/bin/sh", "-c", "echo ran"]);
    assert_eq!(output.status.code(), Some(125));
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
}

#[test]
#[ignore = "needs cgroups v2 with systemd or root"]
fn memory_limit_kills_the_command() {
    let output = sorby(&["--memory", "40M"], &["python3", "-c", "x = 'a' * (200 << 20)"]).output().unwrap();
    assert_eq!(output.status.code(), Some(137), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("ran out of its 40 MiB"));
}

#[test]
#[ignore = "needs cgroups v2 with systemd or root"]
fn process_limit_stops_a_fork_bomb() {
    let script = "
import os, time
n = 0
try:
    while n < 500:
        if os.fork() == 0: time.sleep(60); os._exit(0)
        n += 1
except BlockingIOError: pass
print(n)";
    let output = sorby(&["--max-pids", "20"], &["python3", "-c", script]).output().unwrap();
    let forks: u32 = String::from_utf8_lossy(&output.stdout).trim().parse().expect("no count");
    assert!((10..20).contains(&forks), "{forks} forks");
}

#[test]
#[ignore = "needs cgroups v2 with systemd or root"]
fn cpu_limit_throttles() {
    let script = "
import time
wall = time.monotonic(); cpu = time.process_time()
while time.monotonic() - wall < 4: pass
print((time.process_time() - cpu) / (time.monotonic() - wall))";
    let output = sorby(&["--cpu", "0.2"], &["python3", "-c", script]).output().unwrap();
    let share: f64 = String::from_utf8_lossy(&output.stdout).trim().parse().expect("no share");
    assert!(share < 0.3, "used {share} of a core");
}

#[test]
#[ignore = "needs cgroups v2 with systemd or root"]
fn limits_and_the_wall_work_together() {
    let script = "
import os, time, urllib.request
try: urllib.request.urlopen('https://huggingface.co/', timeout=5); print('REACHED')
except OSError as e: print(e)
wall = time.monotonic(); cpu = time.process_time()
while time.monotonic() - wall < 3: pass
print('slow' if (time.process_time() - cpu) / (time.monotonic() - wall) < 0.4 else 'FAST')
forks = 0
try:
    while forks < 500:
        if os.fork() == 0: time.sleep(60); os._exit(0)
        forks += 1
except BlockingIOError: pass
print('few' if forks < 20 else 'MANY', flush=True)
x = 'a' * (200 << 20)
print('GREEDY')";
    let options = ["--memory", "60M", "--cpu", "0.3", "--max-pids", "20"];
    let (output, stderr, log) = walled(&scratch("walled-limits"), &options, script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("403 Blocked by the Blackwall") && stdout.ends_with("slow\nfew\n"), "{stdout}{stderr}");
    assert_eq!(output.status.code(), Some(137), "{stderr}");
    for message in ["ran out of its 60 MiB", "limit of 20 processes", "the wall blocked 1 attempt"] {
        assert!(stderr.contains(message), "{message:?} not in {stderr}");
    }
    assert!(log.contains(r#""verdict":"denied","target":"huggingface.co:443""#), "{log}");
}
