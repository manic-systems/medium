# medium

A pure-Rust, async implementation of the Nix worker protocol: the wire protocol
a Nix client speaks to `nix-daemon`. medium implements protocol 1.35 (magic
`0x123`) on both ends:

- a server, `serve` with the `Handler` trait, which decodes ops, drives your
  handler and encodes replies, so you can stand up a daemon, a build farm
  gateway or a caching proxy;
- a client, `Client`, which talks to a real `nix-daemon` or any remote store
  speaking the protocol.

Wire primitives are implemented in the crate (`wire`), and store paths and
content addressing come from `hallmark`. NAR copying is async and streaming.
There is no `nix-compat`, no C++ and no `unsafe`.

## Server

A handler implements the required ops (`is_valid_path`, `add_to_store`,
`ensure_path`, `query_path_info`, `query_valid_paths`, `build_derivation`,
`nar_from_path`, `add_to_store_nar`, `query_missing`,
`query_derivation_output_map` and `build_paths`); the rest have defaults.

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
    let _ = serve(reader, writer, "medium 1.0", &mut MyStore).await;
  }
}
```

The op futures hold non-`Send` borrows of the connection, so serve concurrent
connections with `tokio::task::spawn_local` on a `LocalSet` rather than
`tokio::spawn`.

## Client

```rust
use medium::Client;
use tokio::net::UnixStream;

async fn query(path: &str) -> Result<(), medium::Error> {
  let conn = UnixStream::connect("/nix/var/nix/daemon-socket/socket").await?;
  let mut client = Client::connect(conn).await?;
  println!("daemon {}", client.daemon_version());
  if let Some(info) = client.query_path_info(path).await? {
    println!("nar size {}", info.nar_size);
  }
  Ok(())
}
```

## Protocol coverage

`Client` implements every op below. On the server side, an op is either a
required `Handler` method or has a default reply, so a partial store still
speaks the full protocol.

<!--markdownlint-disable MD013-->

| Op (number)                     | Handler                | Notes                          |
| ------------------------------- | ---------------------- | ------------------------------ |
| `IsValidPath` (1)               | required               |                                |
| `QueryReferrers` (6)            | default `[]`           |                                |
| `AddToStore` (7)                | required               | content-addressed dump         |
| `BuildPaths` (9)                | via `build_paths`      | single success flag            |
| `EnsurePath` (10)               | required               |                                |
| `AddTempRoot` (11)              | default no-op          |                                |
| `AddIndirectRoot` (12)          | default no-op          |                                |
| `FindRoots` (14)                | default `[]`           | returns `Root` pairs           |
| `SetOptions` (19)               | default ignore         |                                |
| `CollectGarbage` (20)           | -                      | client only                    |
| `QueryPathInfo` (26)            | required               |                                |
| `QueryPathFromHashPart` (29)    | default `None`         |                                |
| `QueryValidPaths` (31)          | required               |                                |
| `QuerySubstitutablePaths` (32)  | default `[]`           |                                |
| `QueryValidDerivers` (33)       | default `[]`           |                                |
| `BuildDerivation` (36)          | required               |                                |
| `AddSignatures` (37)            | default no-op          |                                |
| `NarFromPath` (38)              | required               | streaming                      |
| `AddToStoreNar` (39)            | required               | streaming, framed              |
| `QueryMissing` (40)             | required               |                                |
| `QueryDerivationOutputMap` (41) | required               |                                |
| `RegisterDrvOutput` (42)        | default no-op          | realisation JSON               |
| `QueryRealisation` (43)         | default `[]`           | realisation JSON               |
| `AddMultipleToStore` (44)       | via `add_to_store_nar` | framed                         |
| `BuildPathsWithResults` (46)    | via `build_paths`      | per-target `KeyedBuildResult`  |
| `AddPermRoot` (47)              | -                      | client only, trusted           |

<!--markdownlint-enable MD013-->

Realisation ops carry the full realisation as JSON. medium always negotiates
protocol 1.31 or newer, so bare output paths never appear on the wire.

Ops that need a full local store are not exposed, since medium is a protocol
crate rather than a store: store maintenance (`OptimiseStore`, `VerifyStore`),
substituter info (`QuerySubstitutablePathInfo(s)`), `AddBuildLog`,
`QueryAllValidPaths`, and the ops Nix itself marks obsolete (`AddTextToStore`,
`ExportPath`/`ImportPaths`, `QueryDeriver`, `QueryDerivationOutputs`/`-Names`,
`HasSubstitutes` and so on). A handler can build any of these on the primitives
in `wire`.

## License

EUPL-1.2. See [LICENSE](./LICENSE).
