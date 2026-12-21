.PHONY: verify fmt bench npm-test npm-pack
verify: npm-test
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace
# The npm packages, laid out from a debug build and run through the launcher. Needs Node 18+.
npm-test:
	cargo build -p harnesswatch
	node npm/test.mjs target/debug/harnesswatch
fmt:
	cargo fmt --all
# The speed promise: a scan over 700 MB of synthetic logs within 60 s (HARNESSWATCH_BENCH_MB,
# HARNESSWATCH_BENCH_MAX_SECS to change either). Needs about 1 GB of free temp space.
bench:
	cargo test --release -p harnesswatch --test bench -- --ignored --nocapture
# The install a user gets, before a release: the two packages npm would download for this machine,
# as tarballs. Then `npm install -g target/npm/*.tgz` and `harnesswatch` is on PATH.
# The packages for this machine, to try an install before a release. rustc writes the paths of
# the sources into the binary; they are rewritten so that it does not carry the home dir, and
# the build stops if it still does. A build dir of its own: other flags would rebuild `release`.
npm-pack:
	RUSTFLAGS="--remap-path-prefix=$(HOME)=~ --remap-path-prefix=$(CURDIR)=." \
		cargo build --release --locked -p harnesswatch --target-dir target/pack
	@if LC_ALL=C grep -a -q -F "$(HOME)" target/pack/release/harnesswatch; then \
		echo "target/pack/release/harnesswatch carries $(HOME)"; exit 1; fi
	node npm/build.mjs pack target/pack/release/harnesswatch target/npm
