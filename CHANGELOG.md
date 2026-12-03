# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.9.0) - 2026-12-03

### Bug Fixes

- Use tx_hash for transaction identity in RecoveredBlock lookups ([#88](https://github.com/paradigmxyz/reth-core/issues/88))
- [codecs] Honor Compact len/remainder contract for zstd envelope and receipt ([#94](https://github.com/paradigmxyz/reth-core/issues/94))
- [codecs] Frame Vec<T> elements by bytes written, not to_compact metadata ([#95](https://github.com/paradigmxyz/reth-core/issues/95))
- [ci] Restore Cyclops trigger permissions ([#82](https://github.com/paradigmxyz/reth-core/issues/82))
- Satisfy clippy doc markdown lint ([#62](https://github.com/paradigmxyz/reth-core/issues/62))

### Dependencies

- [deps] Bump evm2 to 1.0.0 ([#97](https://github.com/paradigmxyz/reth-core/issues/97))
- [codecs] Avoid scratch allocations for bounded Compact structs ([#72](https://github.com/paradigmxyz/reth-core/issues/72))
- [deps] Remove unused crypto dependencies ([#84](https://github.com/paradigmxyz/reth-core/issues/84))
- [deps] Bump Swatinem/rust-cache from 2.9.2 to 2.9.3 in the ci-weekly group ([#79](https://github.com/paradigmxyz/reth-core/issues/79))
- [deps] Bump evm2 ([#76](https://github.com/paradigmxyz/reth-core/issues/76))
- [deps] Bump zstd to 0.14.3 ([#74](https://github.com/paradigmxyz/reth-core/issues/74))
- [primitives] Remove revm type dependencies ([#33](https://github.com/paradigmxyz/reth-core/issues/33))
- [deps] Track seven-day-old Cargo lockfile ([#71](https://github.com/paradigmxyz/reth-core/issues/71))
- [deps] Update rstest requirement from 0.26.1 to 0.27.0 ([#70](https://github.com/paradigmxyz/reth-core/issues/70))
- [deps] Bump actions/checkout ([#69](https://github.com/paradigmxyz/reth-core/issues/69))
- [deps] Add seven-day Cargo cooldown ([#68](https://github.com/paradigmxyz/reth-core/issues/68))

### Features

- [codecs] Implement Compact for usize and register B512 compression ([#81](https://github.com/paradigmxyz/reth-core/issues/81))

### Miscellaneous Tasks

- Use snake_case lint names in Cargo.toml ([#77](https://github.com/paradigmxyz/reth-core/issues/77))
- [ci] Enable Cyclops and fix test dependency resolution ([#67](https://github.com/paradigmxyz/reth-core/issues/67))
- Allow Git dependency sources ([#63](https://github.com/paradigmxyz/reth-core/issues/63))
- [ci] Use vendored dtolnay/rust-toolchain ([#61](https://github.com/paradigmxyz/reth-core/issues/61))

### Performance

- [primitives-traits] Hash txs before rpc block clone ([#89](https://github.com/paradigmxyz/reth-core/issues/89))

### Refactor

- [codecs] Inline SCALE encoding ([#83](https://github.com/paradigmxyz/reth-core/issues/83))

## [0.8.2](https://github.com/paradigmxyz/reth-core/releases/tag/v0.8.2) - 2026-09-29

### Dependencies

- Bump gh-actions to d5402286 ([#58](https://github.com/paradigmxyz/reth-core/issues/58))
- [deps] Bump quanta to 0.13 ([#56](https://github.com/paradigmxyz/reth-core/issues/56))

### Features

- [primitives-traits] Add Account::new and with_extension ([#60](https://github.com/paradigmxyz/reth-core/issues/60))
- [primitives-traits] Impl Error for AccountExtensionsUnsupported ([#59](https://github.com/paradigmxyz/reth-core/issues/59))

### Miscellaneous Tasks

- Release 0.8.2
- [ci] Migrate deny and refresh gh-actions ([#55](https://github.com/paradigmxyz/reth-core/issues/55))
- Update gh-actions and deny workflow pins ([#57](https://github.com/paradigmxyz/reth-core/issues/57))
- Remove alloy-genesis git patch ([#54](https://github.com/paradigmxyz/reth-core/issues/54))

## [0.8.1](https://github.com/paradigmxyz/reth-core/releases/tag/v0.8.1) - 2026-09-24

### Bug Fixes

- [rpc] Preserve block size in responses ([#53](https://github.com/paradigmxyz/reth-core/issues/53))

### Miscellaneous Tasks

- Release 0.8.1

## [0.8.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.8.0) - 2026-09-24

### Dependencies

- [ci] Protect dependency installs with Aegis ([#49](https://github.com/paradigmxyz/reth-core/issues/49))

### Features

- [primitives] Support account extensions ([#45](https://github.com/paradigmxyz/reth-core/issues/45))

### Miscellaneous Tasks

- Release 0.8.0
- Use released revm account extension support ([#52](https://github.com/paradigmxyz/reth-core/issues/52))

### Refactor

- [rpc] Remove block size from header conversion ([#44](https://github.com/paradigmxyz/reth-core/issues/44))

## [0.7.1](https://github.com/paradigmxyz/reth-core/releases/tag/v0.7.1) - 2026-09-14

### Bug Fixes

- [codecs] Remove redundant clones in codec tests ([#46](https://github.com/paradigmxyz/reth-core/issues/46))

### Features

- [primitives-traits] Add Account::apply_bal_info ([#47](https://github.com/paradigmxyz/reth-core/issues/47))

### Miscellaneous Tasks

- Release 0.7.1

## [0.7.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.7.0) - 2026-08-26

### Dependencies

- Bump revm to 43.0.0 ([#43](https://github.com/paradigmxyz/reth-core/issues/43))

### Miscellaneous Tasks

- Release 0.7.0

## [0.6.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.6.0) - 2026-07-31

### Dependencies

- Bump revm to 42.0.0 ([#41](https://github.com/paradigmxyz/reth-core/issues/41))

### Miscellaneous Tasks

- Release 0.6.0

### Testing

- [codecs] Assert rlp encoded byte roundtrips ([#39](https://github.com/paradigmxyz/reth-core/issues/39))

## [0.5.2](https://github.com/paradigmxyz/reth-core/releases/tag/v0.5.2) - 2026-06-18

### Features

- [primitives-traits] Impl PartialEq for SealedOrRecoveredBlock ([#34](https://github.com/paradigmxyz/reth-core/issues/34))

### Miscellaneous Tasks

- Release 0.5.2

## [0.5.1](https://github.com/paradigmxyz/reth-core/releases/tag/v0.5.1) - 2026-06-15

### Features

- [primitives] Implement Deref for SealedBlockWith ([#32](https://github.com/paradigmxyz/reth-core/issues/32))

### Miscellaneous Tasks

- Release 0.5.1

## [0.5.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.5.0) - 2026-06-12

### Dependencies

- Bump revm crates to 41.0.0 ([#31](https://github.com/paradigmxyz/reth-core/issues/31))

### Features

- [primitives] Add block hash if block access list helper ([#29](https://github.com/paradigmxyz/reth-core/issues/29))

### Miscellaneous Tasks

- Release 0.5.0

### Other

- Allow proc-macro-error2 advisory ([#30](https://github.com/paradigmxyz/reth-core/issues/30))

### Refactor

- [primitives] Inline primitives trait helpers ([#28](https://github.com/paradigmxyz/reth-core/issues/28))

## [0.4.2](https://github.com/paradigmxyz/reth-core/releases/tag/v0.4.2) - 2026-06-07

### Features

- [primitives] Add sealed-or-recovered block wrapper ([#23](https://github.com/paradigmxyz/reth-core/issues/23))

### Miscellaneous Tasks

- Release 0.4.2

### Performance

- [primitives] Optimize sealed block decoding ([#27](https://github.com/paradigmxyz/reth-core/issues/27))

## [0.4.1](https://github.com/paradigmxyz/reth-core/releases/tag/v0.4.1) - 2026-06-05

### Bug Fixes

- [primitives] Avoid sealed block clone during encoding ([#26](https://github.com/paradigmxyz/reth-core/issues/26))

### Features

- [primitives-traits] Make quanta opt-in for FastInstant ([#25](https://github.com/paradigmxyz/reth-core/issues/25))

### Miscellaneous Tasks

- Release 0.4.1

## [0.4.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.4.0) - 2026-05-21

### Features

- [primitives] Add SealedBlockWith ([#21](https://github.com/paradigmxyz/reth-core/issues/21))

### Miscellaneous Tasks

- Release 0.4.0
- Integrate revm devnet7 (rev f7ccd08c) ([#22](https://github.com/paradigmxyz/reth-core/issues/22))

## [0.3.1](https://github.com/paradigmxyz/reth-core/releases/tag/v0.3.1) - 2026-04-24

### Features

- [primitives-traits] Add missing HeaderMut setters ([#15](https://github.com/paradigmxyz/reth-core/issues/15))

### Miscellaneous Tasks

- Release 0.3.1
- Add timestamp into tx info ([#16](https://github.com/paradigmxyz/reth-core/issues/16))

## [0.3.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.3.0) - 2026-04-14

### Dependencies

- Bump revm ([#10](https://github.com/paradigmxyz/reth-core/issues/10))

### Miscellaneous Tasks

- Release 0.3.0

## [0.2.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.2.0) - 2026-04-13

### Dependencies

- Bump alloy deps to 2.0 ([#13](https://github.com/paradigmxyz/reth-core/issues/13))

### Miscellaneous Tasks

- Release 0.2.0
- Release 0.2.0
- [deny] Ignore RUSTSEC-2026-0097 rand advisory ([#11](https://github.com/paradigmxyz/reth-core/issues/11))

## [0.1.1](https://github.com/paradigmxyz/reth-core/releases/tag/v0.1.1) - 2026-04-10

### Bug Fixes

- [codecs] Add Compact impl for NonZeroU64 ([#9](https://github.com/paradigmxyz/reth-core/issues/9))

### Documentation

- Add reth-rpc-traits crate ([#8](https://github.com/paradigmxyz/reth-core/issues/8))
- List primitives-traits crate in README ([#5](https://github.com/paradigmxyz/reth-core/issues/5))

### Features

- Add reth-rpc-traits crate ([#6](https://github.com/paradigmxyz/reth-core/issues/6))

### Miscellaneous Tasks

- Release 0.1.1
- Release 0.1.0

## [0.1.0](https://github.com/paradigmxyz/reth-core/releases/tag/v0.1.0) - 2026-03-25

### Bug Fixes

- No_std reth-codecs

### Features

- Add reth-primitives-traits crate ([#4](https://github.com/paradigmxyz/reth-core/issues/4))
- DecompressError ([#3](https://github.com/paradigmxyz/reth-core/issues/3))
- .github ([#2](https://github.com/paradigmxyz/reth-core/issues/2))
- [codecs] Add Compress and Decompress traits
- Move reth-zstd-compressors into workspace
- Init reth-core with reth-codecs and reth-codecs-derive

### Miscellaneous Tasks

- Release 0.1.0
- Release 0.1.0
- Add cliff.toml
- Update deny.toml
- Add crate descriptions
- Fix no std check
- Fix ci
- 0.1.0
- Add licenses, config files, and release tooling

### Other

- Add CHANGELOG.md
- Create README.md
- Remove op

<!-- generated by git-cliff -->
