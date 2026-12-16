#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|s| s == "--observe-pipe") {
        return nexora::system::pktmon::run_helper(&args);
    }
    if args.is_empty()
        || args[0] == "--open"
        || args[0] == "--verify-ui"
        || std::path::Path::new(&args[0])
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("nexora"))
    {
        let result = nexora::desktop::run(&args);
        if result.is_err() && !args.iter().any(|a| a == "--verify-ui") {
            nexora::system::startup_message()
        }
        return result;
    }
    nexora::batch::run(&args)
}
