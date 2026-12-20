# Mutation check (HE1 core)

Hand mutants of `core/src/main.rt`, each built with `rattle build --unproved` and run through
`rattle/check.sh` against the vectors and randomized differential; every mutant was caught and
reverted.

1. `sensitive_component`: drop the `*.pem` branch (return 0 instead of 3).
   Caught by vector `jail-sensitive-pem` (`REFUSE sensitive pem` vs `OK`).
2. `comps_prefix`: change `if root.len() > path.len()` to `if root.len() >= path.len()`.
   Caught by vector `jail-ok-root-equal` (`OK` vs `REFUSE outside`).
3. `allow_name_char`: allow `/` (add `|| c == '/'`).
   Caught by vector `allow-path-slash` (`ERR bad_name 2 ...` vs `OK ...`).

`--unproved`: no proof is checked; these are differential tests, not a theorem.
