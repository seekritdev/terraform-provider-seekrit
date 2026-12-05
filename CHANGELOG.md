# Changelog

## [2.4.0](https://github.com/mileszim/seekrit/compare/terraform-provider-v2.3.0...terraform-provider-v2.4.0) (2026-12-05)


### Features

* **clients:** resolve ML-KEM-1024 with existing workload credentials ([#710](https://github.com/mileszim/seekrit/issues/710)) ([9f677cb](https://github.com/mileszim/seekrit/commit/9f677cb2bb737c001150ef0192f1a3c98a9e21c5))

## [2.3.0](https://github.com/mileszim/seekrit/compare/terraform-provider-v2.2.0...terraform-provider-v2.3.0) (2026-12-04)


### Features

* **keyring:** reuse account keys and default service tokens to ML-KEM-1024 ([#701](https://github.com/mileszim/seekrit/issues/701)) ([ff1cdd2](https://github.com/mileszim/seekrit/commit/ff1cdd2cd66a898ab7f57d6b95e7c8f6b1b62f3d))

## [2.2.0](https://github.com/mileszim/seekrit/compare/terraform-provider-v2.1.0...terraform-provider-v2.2.0) (2026-11-11)


### Features

* **site:** one category sentence across site, llms.txt and package descriptions ([#580](https://github.com/mileszim/seekrit/issues/580)) ([7a3eb05](https://github.com/mileszim/seekrit/commit/7a3eb055806625b225f3f86491b54969a8c9fdda))

## [2.1.0](https://github.com/mileszim/seekrit/compare/terraform-provider-v2.0.0...terraform-provider-v2.1.0) (2026-10-28)


### Features

* add member role editing and complete app key access ([#548](https://github.com/mileszim/seekrit/issues/548)) ([832e258](https://github.com/mileszim/seekrit/commit/832e258c9c0fbb2d25185d859c79f09fcfe90bf7))

## [2.0.0](https://github.com/mileszim/seekrit/compare/terraform-provider-v1.0.2...terraform-provider-v2.0.0) (2026-10-27)


### ⚠ BREAKING CHANGES

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542))

### Bug Fixes

* **auth:** keep service-token private keys off the wire ([#542](https://github.com/mileszim/seekrit/issues/542)) ([109d2fa](https://github.com/mileszim/seekrit/commit/109d2fa9a5acbde593d5a96690a2613f1d9d1388))

## [1.0.2](https://github.com/mileszim/seekrit/compare/terraform-provider-v1.0.1...terraform-provider-v1.0.2) (2026-09-23)


### Dependencies

* **deps:** bump github.com/hashicorp/hcl/v2 from 2.24.0 to 2.25.0 in /apps/terraform-provider-seekrit in the go group across 1 directory ([#450](https://github.com/mileszim/seekrit/issues/450)) ([6320d41](https://github.com/mileszim/seekrit/commit/6320d413b0c817b71cf7084e16974562d7388d85))

## [1.0.1](https://github.com/mileszim/seekrit/compare/terraform-provider-v1.0.0...terraform-provider-v1.0.1) (2026-09-09)


### Miscellaneous Chores

* **deps:** bump golang.org/x/crypto ([#356](https://github.com/mileszim/seekrit/issues/356)) ([4dc4ef6](https://github.com/mileszim/seekrit/commit/4dc4ef602c25d0482a8eef181ef6ca09c4583707))
* **deps:** bump google.golang.org/grpc ([#355](https://github.com/mileszim/seekrit/issues/355)) ([dba7b12](https://github.com/mileszim/seekrit/commit/dba7b120d52ffc47b645b7b493a7848511a82ebc))

## 1.0.0 (2026-08-21)


### Features

* **terraform:** Terraform provider under the seekritdev namespace ([#265](https://github.com/mileszim/seekrit/issues/265)) ([5d89ed3](https://github.com/mileszim/seekrit/commit/5d89ed348666fb5ef64f30fb964c7a2705843586))
