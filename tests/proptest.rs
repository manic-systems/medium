use medium::{
  BasicDerivation,
  ClientSettings,
  DerivationOutput,
  DerivedPath,
  Outputs,
};
use proptest::prelude::*;
use tokio::runtime::Builder;

fn block_on<F: Future>(fut: F) -> F::Output {
  Builder::new_current_thread().build().unwrap().block_on(fut)
}

fn opaque() -> impl Strategy<Value = DerivedPath> {
  "[a-zA-Z0-9/._-]{0,40}".prop_map(DerivedPath::Opaque)
}

fn built() -> impl Strategy<Value = DerivedPath> {
  let drv = "[a-zA-Z0-9/._-]{1,40}";
  let names = prop::collection::vec("[a-z]{1,8}", 1..4);
  prop_oneof![
    drv.prop_map(|drv| {
      DerivedPath::Built {
        drv,
        outputs: Outputs::All,
      }
    }),
    (drv, names).prop_map(|(drv, names)| {
      DerivedPath::Built {
        drv,
        outputs: Outputs::Names(names),
      }
    }),
  ]
}

fn derived_path() -> impl Strategy<Value = DerivedPath> {
  prop_oneof![opaque(), built()]
}

fn client_settings() -> impl Strategy<Value = ClientSettings> {
  (
    any::<bool>(),
    any::<bool>(),
    any::<bool>(),
    any::<u64>(),
    any::<u64>(),
    any::<u64>(),
    any::<u64>(),
    any::<u64>(),
    any::<bool>(),
    prop::collection::vec((".*", ".*"), 0..8),
  )
    .prop_map(
      |(
        keep_failed,
        keep_going,
        try_fallback,
        verbosity,
        max_build_jobs,
        max_silent_time,
        verbose_build,
        build_cores,
        use_substitutes,
        overrides,
      )| {
        ClientSettings {
          keep_failed,
          keep_going,
          try_fallback,
          verbosity,
          max_build_jobs,
          max_silent_time,
          verbose_build,
          build_cores,
          use_substitutes,
          overrides,
        }
      },
    )
}

fn derivation_output() -> impl Strategy<Value = DerivationOutput> {
  (".*", ".*", ".*", ".*").prop_map(|(name, path, hash_algo, hash)| {
    DerivationOutput {
      name,
      path,
      hash_algo,
      hash,
    }
  })
}

fn basic_derivation() -> impl Strategy<Value = BasicDerivation> {
  (
    prop::collection::vec(derivation_output(), 0..4),
    prop::collection::vec(".*", 0..4),
    ".*",
    ".*",
    prop::collection::vec(".*", 0..4),
    prop::collection::vec((".*", ".*"), 0..4),
  )
    .prop_map(|(outputs, input_srcs, platform, builder, args, env)| {
      BasicDerivation {
        outputs,
        input_srcs,
        platform,
        builder,
        args,
        env: env.into_iter().collect(),
      }
    })
}

proptest! {
  #[test]
  fn derived_path_round_trips(path in derived_path()) {
    let parsed: DerivedPath = path.to_string().parse().unwrap();
    prop_assert_eq!(&parsed, &path);
    block_on(async {
      let mut buf = Vec::new();
      path.write(&mut buf).await.unwrap();
      let back = DerivedPath::read(&mut buf.as_slice()).await.unwrap();
      assert_eq!(back, path);
    });
  }

  #[test]
  fn client_settings_round_trips(settings in client_settings()) {
    block_on(async {
      let mut buf = Vec::new();
      settings.write(&mut buf).await.unwrap();
      let mut slice = buf.as_slice();
      let back = ClientSettings::read(&mut slice).await.unwrap();
      assert_eq!(back, settings);
      assert_eq!(slice, b"");
    });
  }

  #[test]
  fn basic_derivation_round_trips(drv in basic_derivation()) {
    let back = BasicDerivation::from_bytes(&drv.to_bytes()).unwrap();
    prop_assert_eq!(back, drv);
  }
}
