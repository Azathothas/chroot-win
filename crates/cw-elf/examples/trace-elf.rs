//! Read-only first-stop tracer for growing interpreter coverage from evidence.

use std::error::Error;
use std::ffi::OsString;
use std::path::PathBuf;

use cw_elf::runtime::{ARCH_SET_FS, GUEST_TID};
use cw_elf::{load_static, Cpu, Interpreter, LoadOptions, Step};

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = std::env::args_os().skip(1);
    let path = arguments
        .next()
        .map(PathBuf::from)
        .ok_or("usage: trace-elf <static-elf> [instruction-budget] [guest-arg ...]")?;
    let mut guest_arguments = arguments.collect::<Vec<OsString>>();
    let budget = guest_arguments
        .first()
        .and_then(|value| value.to_str())
        .and_then(|value| value.parse::<u64>().ok())
        .inspect(|_| {
            guest_arguments.remove(0);
        })
        .unwrap_or(100_000);
    let guest_argv0 = if guest_arguments.first().and_then(|value| value.to_str()) == Some("--argv0")
    {
        guest_arguments.remove(0);
        if guest_arguments.is_empty() {
            return Err("--argv0 requires a guest argument name".into());
        }
        guest_arguments.remove(0)
    } else {
        path.as_os_str().to_os_string()
    };
    let image = std::fs::read(&path)?;
    let mut options = LoadOptions::new(guest_argv0.to_string_lossy().as_bytes()).random([0xA5; 16]);
    for argument in &guest_arguments {
        options = options.arg(argument.to_string_lossy().as_bytes());
    }
    let mut loaded = load_static(&image, options)?;
    println!(
        "loaded={} bytes={} entry={:#x} rsp={:#x} phdr={:#x} argv0={:?} guest_args={:?}",
        path.display(),
        image.len(),
        loaded.registers.rip,
        loaded.registers.rsp,
        loaded.image_info.phdr,
        guest_argv0,
        guest_arguments
    );

    let mut cpu = Interpreter::new(loaded.registers);
    let mut handled_syscalls = 0u64;
    for completed in 0..budget {
        match cpu.step(&mut loaded.memory) {
            Ok(Step::Continue) => {}
            Ok(Step::Syscall(request)) => {
                if request.nr == 158 && request.args[0] == ARCH_SET_FS {
                    cpu.registers_mut().fs_base = request.args[1];
                    cpu.complete_syscall(0);
                    handled_syscalls += 1;
                    println!(
                        "resume=syscall completed={} nr={} operation=ARCH_SET_FS value={:#x}",
                        completed + 1,
                        request.nr,
                        request.args[1]
                    );
                    continue;
                }
                if request.nr == 218 {
                    cpu.complete_syscall(GUEST_TID);
                    handled_syscalls += 1;
                    println!(
                        "resume=syscall completed={} nr={} operation=set_tid_address value={:#x} tid={}",
                        completed + 1,
                        request.nr,
                        request.args[0],
                        GUEST_TID
                    );
                    continue;
                }
                if matches!(request.nr, 102 | 104 | 107 | 108) {
                    cpu.complete_syscall(0);
                    handled_syscalls += 1;
                    println!(
                        "resume=syscall completed={} nr={} operation=identity result=0",
                        completed + 1,
                        request.nr
                    );
                    continue;
                }
                if request.nr == 1 && matches!(request.args[0], 1 | 2) {
                    let count = usize::try_from(request.args[2])?;
                    let bytes = loaded.memory.read(request.args[1], count)?;
                    println!(
                        "resume=syscall completed={} nr={} operation=write fd={} bytes={} data={:?}",
                        completed + 1,
                        request.nr,
                        request.args[0],
                        bytes.len(),
                        String::from_utf8_lossy(bytes)
                    );
                    cpu.complete_syscall(i64::try_from(bytes.len())?);
                    handled_syscalls += 1;
                    continue;
                }
                println!(
                    "stop=syscall completed={} handled_syscalls={} rip={:#x} nr={} args={:x?}",
                    completed + 1,
                    handled_syscalls,
                    cpu.registers().rip,
                    request.nr,
                    request.args
                );
                return Ok(());
            }
            Err(error) => {
                println!(
                    "stop=error completed={} handled_syscalls={} rip={:#x} detail={error}",
                    completed,
                    handled_syscalls,
                    cpu.registers().rip
                );
                return Ok(());
            }
        }
    }
    println!(
        "stop=budget completed={budget} handled_syscalls={handled_syscalls} rip={:#x}",
        cpu.registers().rip
    );
    Ok(())
}
