use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;

use awstate::CredentialsUnavailable;
use awstate::cli::{Args, Command, OutputFormat};

const EXIT_FINDINGS: u8 = 2;
const EXIT_CREDENTIALS: u8 = 3;

#[tokio::main]
async fn main() -> ExitCode {
    match Box::pin(run()).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {err:?}");
            if err.downcast_ref::<CredentialsUnavailable>().is_some() {
                ExitCode::from(EXIT_CREDENTIALS)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

async fn run() -> Result<ExitCode> {
    let mut args = Args::parse();
    match &args.command {
        Some(Command::Show(show)) => {
            print!("{}", awstate::show::run(show)?);
            return Ok(ExitCode::SUCCESS);
        }
        Some(Command::Profiles(profiles)) => {
            if let Some(name) = &profiles.check {
                return Ok(if awstate::profiles::is_configured(name)? {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                });
            }
            print!("{}", awstate::profiles::list(profiles.prefix.as_deref())?);
            return Ok(ExitCode::SUCCESS);
        }
        None => {}
    }
    if args.profile.is_none() {
        args.profile = awstate::profiles::prompt_if_unset()?;
    }

    let level = match args.verbose {
        0 => "warn",
        1 => "awstate=info,warn",
        _ => "awstate=debug,info",
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level)),
        )
        .with_writer(std::io::stderr)
        .init();

    let (fail_on, format) = (args.fail_on, args.format);
    let snapshot = Box::pin(awstate::run(args)).await?;
    match format {
        OutputFormat::Text => print!("{}", snapshot.report.to_text()),
        OutputFormat::Json => println!("{}", snapshot.report.to_json()?),
    }
    if let (Some(threshold), Some(worst)) = (fail_on, snapshot.worst)
        && worst >= threshold
    {
        return Ok(ExitCode::from(EXIT_FINDINGS));
    }
    Ok(ExitCode::SUCCESS)
}
