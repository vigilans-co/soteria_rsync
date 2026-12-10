use std::io;
use std::process::ExitCode;

use clap::CommandFactory;
use srsync_engine::CancellationToken;
use srsync_fs::raise_nofile_limit;

use srsync_cli::cli::{Cli, Command, parse_cli_from};
use srsync_cli::client::{run_ls, run_sync};
use srsync_cli::daemon::run_serve;
use srsync_cli::exit::{CliError, EXIT_INTERRUPTED, EXIT_OK, EXIT_USAGE};
use srsync_cli::keys::{run_key_command, run_keygen};
use srsync_cli::report::init_logging;

fn main() -> ExitCode {
    raise_nofile_limit();

    let (cli, ordered_filters) = match parse_cli_from(std::env::args_os()) {
        Ok(x) => x,
        Err(e) => {
            let code = match e.kind() {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {
                    let _ = e.print();
                    EXIT_OK
                }
                _ => {
                    let _ = e.print();
                    EXIT_USAGE
                }
            };
            return ExitCode::from(code as u8);
        }
    };

    if let Some(Command::Completions { shell }) = cli.command {
        let mut cmd = Cli::command();
        clap_complete::generate(shell, &mut cmd, "srsync", &mut io::stdout());
        return ExitCode::SUCCESS;
    }

    if let Some(Command::Keygen(args)) = cli.command {
        return match run_keygen(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("srsync: {e}");
                ExitCode::from(e.code as u8)
            }
        };
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("srsync: failed to start async runtime: {e}");
            return ExitCode::from(1);
        }
    };

    let code = rt.block_on(async move {
        match cli.command {
            Some(Command::Ls(args)) => {
                let _rec = init_logging(args.debug.as_deref(), 0, None, false, None);
                match run_ls(args).await {
                    Ok(()) => EXIT_OK,
                    Err(e) => {
                        eprintln!("srsync: {e}");
                        e.code
                    }
                }
            }
            Some(Command::Serve(args)) => {
                let log_json = args.log_format.eq_ignore_ascii_case("json");
                let _rec = init_logging(
                    args.debug.as_deref(),
                    0,
                    args.log_file.as_deref(),
                    log_json,
                    None,
                );
                match run_serve(args).await {
                    Ok(()) => EXIT_OK,
                    Err(e) => {
                        eprintln!("srsync: {e}");
                        e.code
                    }
                }
            }
            Some(Command::Key(cmd)) => match run_key_command(cmd).await {
                Ok(()) => EXIT_OK,
                Err(e) => {
                    eprintln!("srsync: {e}");
                    e.code
                }
            },
            Some(Command::Keygen(_)) | Some(Command::Completions { .. }) => EXIT_OK,
            None => {
                if cli.sync.operands.is_empty() {
                    let _ = Cli::command().print_help();
                    println!();
                    return EXIT_USAGE;
                }
                let cancel = CancellationToken::new();
                let sig_cancel = cancel.clone();
                tokio::spawn(async move {
                    let mut sigint =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                            .ok();
                    let mut sigterm =
                        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                            .ok();
                    wait_signal(&mut sigint, &mut sigterm).await;
                    sig_cancel.cancel();
                    // Second Ctrl-C / SIGTERM forces immediate exit.
                    wait_signal(&mut sigint, &mut sigterm).await;
                    std::process::exit(EXIT_INTERRUPTED);
                });

                match run_sync(cli.sync, ordered_filters, cancel).await {
                    Ok((code, _rec)) => code,
                    Err((err, rec)) => {
                        print_error_and_flight_recorder(&err, &rec);
                        if err.code == EXIT_INTERRUPTED {
                            EXIT_INTERRUPTED
                        } else {
                            err.code
                        }
                    }
                }
            }
        }
    });

    ExitCode::from(code as u8)
}

async fn wait_signal(
    sigint: &mut Option<tokio::signal::unix::Signal>,
    sigterm: &mut Option<tokio::signal::unix::Signal>,
) {
    tokio::select! {
        _ = async {
            if let Some(s) = sigint.as_mut() {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
        _ = async {
            if let Some(s) = sigterm.as_mut() {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

fn print_error_and_flight_recorder(err: &CliError, rec: &srsync_cli::report::FlightRecorder) {
    eprintln!("srsync: {err}");
    if err.fatal
        && err.code != EXIT_USAGE
        && err.code != EXIT_INTERRUPTED
        && let Ok(Some(path)) = rec.flush_to_temp_file()
    {
        eprintln!("srsync: debug trace saved to {}", path.display());
    }
}
