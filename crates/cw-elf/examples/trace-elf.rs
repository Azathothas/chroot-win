//! Read-only first-stop tracer for growing interpreter coverage from evidence.

use std::error::Error;
use std::path::PathBuf;

use cw_elf::{load_static, Cpu, Interpreter, LoadOptions, Step};

fn main() -> Result<(), Box<dyn Error>> {
    let path = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: trace-elf <static-elf> [instruction-budget]")?;
    let budget = std::env::args()
        .nth(2)
        .map(|value| value.parse::<u64>())
        .transpose()?
        .unwrap_or(100_000);
    let image = std::fs::read(&path)?;
    let mut loaded = load_static(
        &image,
        LoadOptions::new(path.to_string_lossy().as_bytes()).random([0xA5; 16]),
    )?;
    println!(
        "loaded={} bytes={} entry={:#x} rsp={:#x} phdr={:#x}",
        path.display(),
        image.len(),
        loaded.registers.rip,
        loaded.registers.rsp,
        loaded.image_info.phdr
    );

    let mut cpu = Interpreter::new(loaded.registers);
    for completed in 0..budget {
        match cpu.step(&mut loaded.memory) {
            Ok(Step::Continue) => {}
            Ok(Step::Syscall(request)) => {
                println!(
                    "stop=syscall completed={} rip={:#x} nr={} args={:x?}",
                    completed + 1,
                    cpu.registers().rip,
                    request.nr,
                    request.args
                );
                return Ok(());
            }
            Err(error) => {
                println!(
                    "stop=error completed={} rip={:#x} detail={error}",
                    completed,
                    cpu.registers().rip
                );
                return Ok(());
            }
        }
    }
    println!(
        "stop=budget completed={budget} rip={:#x}",
        cpu.registers().rip
    );
    Ok(())
}
