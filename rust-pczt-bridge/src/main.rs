use std::{
    env,
    io::{self, Read},
    process::ExitCode,
};

use rust_pczt_bridge::{
    cmd_init_fixture, cmd_relayer_finalize, cmd_relayer_sponsor, cmd_tamper_attack,
    cmd_user_create, cmd_user_sign, BridgeError, InitFixtureRequest, RelayerFinalizeRequest,
    RelayerSponsorRequest, TamperAttackRequest, UserCreateRequest, UserSignRequest,
};
use serde::{de::DeserializeOwned, Serialize};

fn read_stdin_json<T: DeserializeOwned>() -> Result<T, BridgeError> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| BridgeError::invalid(format!("failed to read stdin: {e}")))?;
    let trimmed = buf.trim();
    if trimmed.is_empty() {
        serde_json::from_str("{}")
            .map_err(|e| BridgeError::invalid(format!("empty stdin invalid for command: {e}")))
    } else {
        serde_json::from_str(trimmed)
            .map_err(|e| BridgeError::invalid(format!("invalid JSON input: {e}")))
    }
}

fn write_stdout_json<T: Serialize>(val: &T) -> ExitCode {
    match serde_json::to_string(val) {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("failed to serialize stdout JSON: {e}");
            ExitCode::FAILURE
        }
    }
}

fn write_error(err: BridgeError) -> ExitCode {
    eprintln!("[rust-pczt-bridge] error: {err}");
    match serde_json::to_string(&err) {
        Ok(s) => println!("{s}"),
        Err(_) => println!("{{\"code\":\"internal_error\",\"message\":\"serialization failed\"}}"),
    }
    ExitCode::FAILURE
}

fn run() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        return write_error(BridgeError::invalid(
            "usage: rust-pczt-bridge <init-fixture|user-create|relayer-sponsor|user-sign|relayer-finalize|tamper-attack>",
        ));
    };

    match cmd.as_str() {
        "init-fixture" => match read_stdin_json::<InitFixtureRequest>().and_then(cmd_init_fixture) {
            Ok(resp) => write_stdout_json(&resp),
            Err(err) => write_error(err),
        },
        "user-create" => match read_stdin_json::<UserCreateRequest>().and_then(cmd_user_create) {
            Ok(resp) => write_stdout_json(&resp),
            Err(err) => write_error(err),
        },
        "relayer-sponsor" => {
            match read_stdin_json::<RelayerSponsorRequest>().and_then(cmd_relayer_sponsor) {
                Ok(resp) => write_stdout_json(&resp),
                Err(err) => write_error(err),
            }
        }
        "user-sign" => match read_stdin_json::<UserSignRequest>().and_then(cmd_user_sign) {
            Ok(resp) => write_stdout_json(&resp),
            Err(err) => write_error(err),
        },
        "relayer-finalize" => {
            match read_stdin_json::<RelayerFinalizeRequest>().and_then(cmd_relayer_finalize) {
                Ok(resp) => write_stdout_json(&resp),
                Err(err) => write_error(err),
            }
        }
        "tamper-attack" => {
            match read_stdin_json::<TamperAttackRequest>().and_then(cmd_tamper_attack) {
                Ok(resp) => write_stdout_json(&resp),
                Err(err) => write_error(err),
            }
        }
        other => write_error(BridgeError::invalid(format!("unknown subcommand: {other}"))),
    }
}

fn main() -> ExitCode {
    run()
}
