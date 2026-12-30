# medium

Async client and server for the Nix worker protocol (1.35), built on `tokio`
and `hallmark`. `Client` talks to `nix-daemon` or any byte stream speaking the
protocol, `serve` drives a `Handler` on the server side, and NAR transfers
stream without buffering whole archives.

## Client

`Client::connect_remote` resolves the daemon socket from `$NIX_REMOTE` (falling
back to `$NIX_DAEMON_SOCKET_PATH`, `$NIX_STATE_DIR`, and
`/nix/var/nix/daemon-socket/socket`). Use `Client::connect_unix` for an explicit
socket path or `Client::connect` for any `AsyncRead + AsyncWrite` stream.

```rust
use medium::Client;

async fn query(path: &str) -> Result<(), medium::Error> {
  let mut client = Client::connect_remote().await?;
  println!("daemon {}", client.daemon_version());
  if let Some(info) = client.query_path_info(path).await? {
    println!("nar size {}", info.nar_size);
  }
  Ok(())
}
```

## Server

Implement `Handler` for the required ops in the table below (optional ops have
default replies) and pass it to `serve`:

```rust
use medium::{DerivedPath, Handler, Missing, OpError, serve};
use tokio::net::UnixListener;

struct MyStore;

impl Handler for MyStore {
  async fn is_valid_path(&mut self, _path: String) -> Result<bool, OpError> {
    Ok(false)
  }

  async fn query_missing(
    &mut self,
    targets: Vec<DerivedPath>,
  ) -> Result<Missing, OpError> {
    Ok(Missing {
      will_build: targets.iter().map(ToString::to_string).collect(),
      ..Missing::default()
    })
  }

  // ...the remaining required ops
}

async fn run(listener: UnixListener) -> std::io::Result<()> {
  loop {
    let (conn, _) = listener.accept().await?;
    let (reader, writer) = conn.into_split();
    let mut store = MyStore;
    let _ = serve(reader, writer, "medium 0.1", &mut store).await;
  }
}
```

Op futures hold non-`Send` borrows of the connection, so drive concurrent
connections with `tokio::task::spawn_local` on a `LocalSet` rather than
`tokio::spawn`.

## Protocol coverage

`Client` implements every op below. `serve` dispatches the server ops to
`Handler`, falling back to defaults for optional ones.

<!--markdownlint-disable MD013-->

| Op (number)                     | Handler                | Notes                         |
| ------------------------------- | ---------------------- | ----------------------------- |
| `IsValidPath` (1)               | required               |                               |
| `QueryReferrers` (6)            | default `[]`           |                               |
| `AddToStore` (7)                | required               | content-addressed dump        |
| `BuildPaths` (9)                | via `build_paths`      | single success flag           |
| `EnsurePath` (10)               | required               |                               |
| `AddTempRoot` (11)              | default no-op          |                               |
| `AddIndirectRoot` (12)          | default no-op          |                               |
| `FindRoots` (14)                | default `[]`           | returns `Root` pairs          |
| `SetOptions` (19)               | default ignore         |                               |
| `CollectGarbage` (20)           | -                      | client only                   |
| `QueryPathInfo` (26)            | required               |                               |
| `QueryPathFromHashPart` (29)    | default `None`         |                               |
| `QueryValidPaths` (31)          | required               |                               |
| `QuerySubstitutablePaths` (32)  | default `[]`           |                               |
| `QueryValidDerivers` (33)       | default `[]`           |                               |
| `BuildDerivation` (36)          | required               |                               |
| `AddSignatures` (37)            | default no-op          |                               |
| `NarFromPath` (38)              | required               | streaming                     |
| `AddToStoreNar` (39)            | required               | streaming, framed             |
| `QueryMissing` (40)             | required               |                               |
| `QueryDerivationOutputMap` (41) | required               |                               |
| `RegisterDrvOutput` (42)        | default no-op          | realisation JSON              |
| `QueryRealisation` (43)         | default `[]`           | realisation JSON              |
| `AddMultipleToStore` (44)       | via `add_to_store_nar` | framed                        |
| `BuildPathsWithResults` (46)    | via `build_paths`      | per-target `KeyedBuildResult` |
| `AddPermRoot` (47)              | -                      | client only, trusted          |

<!--markdownlint-enable MD013-->

Protocol 1.35 is required on both ends, so realisation ops carry JSON
realisations rather than bare output paths.

Not implemented: store maintenance (`OptimiseStore`, `VerifyStore`),
substituter metadata (`QuerySubstitutablePathInfo(s)`), `AddBuildLog`,
`QueryAllValidPaths`, and obsolete Nix ops (`AddTextToStore`,
`ExportPath`/`ImportPaths`, `QueryDeriver`, `QueryDerivationOutputs`/`-Names`,
`HasSubstitutes`, etc.).

## License

EUPL-1.2. See [LICENSE](./LICENSE).
