use sigmaos_seccomp::{
    ArgMatch, ArgOp, DefaultAction, RuleAction, SeccompManager, SeccompProfile, SyscallRule,
};
use std::path::PathBuf;
use std::process;

fn state_path() -> PathBuf {
    dirs::state_dir()
        .map(|p| p.join("sigmaos/seccomp.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/seccomp.json"))
}

fn parse_default(s: &str) -> DefaultAction {
    match s {
        "allow" => DefaultAction::Allow,
        "kill" => DefaultAction::Kill,
        "kill-thread" => DefaultAction::KillThread,
        "log-allow" => DefaultAction::LogAllow,
        "log-block" => DefaultAction::LogBlock,
        _ => DefaultAction::Errno(1),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  profiles                List profiles");
        eprintln!(
            "  add <name> <arch> <default>  Create profile (allow|kill|errno|log-allow|log-block)"
        );
        eprintln!("  remove <name>           Remove profile");
        eprintln!("  get <name>              Show profile");
        eprintln!("  allow <name> <nr>       Add allow rule for syscall");
        eprintln!("  block <name> <nr>       Add block rule for syscall");
        eprintln!("  errno <name> <nr> <code> Add errno rule");
        eprintln!("  eval <name> <nr>        Evaluate syscall");
        eprintln!("  record <pid> <profile>  Record filter application");
        eprintln!("  path                    Show state path");
        process::exit(1);
    }

    let mut mgr = SeccompManager::new(state_path())?;

    match args[1].as_str() {
        "profiles" => {
            for p in mgr.list_profiles() {
                println!(
                    "{} arch={} default={} rules={} enabled={}",
                    p.name,
                    p.arch,
                    p.default_action.as_str(),
                    p.rules.len(),
                    p.enabled
                );
            }
        }
        "add" => {
            if args.len() < 5 {
                eprintln!("Usage: {} add <name> <arch> <default>", args[0]);
                process::exit(1);
            }
            let profile =
                SeccompProfile::new(args[2].clone(), args[3].clone(), parse_default(&args[4]))?;
            mgr.add_profile(profile)?;
            mgr.save()?;
            println!("Profile added");
        }
        "remove" => {
            if args.len() < 3 {
                eprintln!("Usage: {} remove <name>", args[0]);
                process::exit(1);
            }
            if mgr.remove_profile(&args[2]) {
                mgr.save()?;
                println!("Profile removed");
            } else {
                eprintln!("Profile not found");
                process::exit(1);
            }
        }
        "get" => {
            if args.len() < 3 {
                eprintln!("Usage: {} get <name>", args[0]);
                process::exit(1);
            }
            match mgr.get_profile(&args[2]) {
                Some(p) => println!("{}", serde_json::to_string_pretty(p)?),
                None => {
                    eprintln!("Profile not found");
                    process::exit(1);
                }
            }
        }
        "allow" | "block" | "errno" => {
            let need = if args[1] == "errno" { 5 } else { 4 };
            if args.len() < need {
                eprintln!("Usage: {} {} <name> <nr> [code]", args[0], args[1]);
                process::exit(1);
            }
            let nr: u32 = args[3].parse()?;
            let action = match args[1].as_str() {
                "allow" => RuleAction::Allow,
                "block" => RuleAction::Block,
                _ => RuleAction::Errno(args[4].parse()?),
            };
            if let Some(p) = mgr.get_profile_mut(&args[2]) {
                p.add_rule(SyscallRule {
                    syscall_nr: nr,
                    action,
                    arg_matches: vec![],
                });
                mgr.save()?;
                println!("Rule added");
            } else {
                eprintln!("Profile not found");
                process::exit(1);
            }
        }
        "eval" => {
            if args.len() < 4 {
                eprintln!("Usage: {} eval <name> <nr>", args[0]);
                process::exit(1);
            }
            let nr: u32 = args[3].parse()?;
            match mgr.get_profile(&args[2]) {
                Some(p) => {
                    println!(
                        "{}",
                        if p.allows(nr, &[]) {
                            "allow"
                        } else {
                            "block/errno"
                        }
                    );
                }
                None => {
                    eprintln!("Profile not found");
                    process::exit(1);
                }
            }
        }
        "record" => {
            if args.len() < 4 {
                eprintln!("Usage: {} record <pid> <profile>", args[0]);
                process::exit(1);
            }
            let pid: u32 = args[2].parse()?;
            mgr.record_filter(pid, &args[3]);
            mgr.save()?;
            println!("Recorded");
        }
        "path" => println!("{}", state_path().display()),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    }
    Ok(())
}
