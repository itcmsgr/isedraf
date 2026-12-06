<!--
SPDX-License-Identifier: MPL-2.0
SPDX-FileCopyrightText: Copyright (c) 2026 Antonios Voulvoulis / ITCMS
-->
# v0.7.x Release acceptance record

Status: PLANNING. The record of the 0.7.x campaign towards 0.7.1, opened with the lab check of D-134 on
2026-12-01. Every build in sections 1 to 4 is a **development build** (`0.7.1-dev`), named by its
source commit; none is a release, and none of these results replaces the acceptance of the release
candidate. Section 5 records the release candidate, section 6 the release.
Raw evidence stays on the lab side (`isedraf-lab-evidence/`); this record is de-identified.

## 1. Native criteria verification (D-134), Debian 12 amd64, 2026-12-01

The two D-134 criteria on a Debian 12 amd64 lab host, Full Audit, from the installed DEB built from
the tree that was committed as the D-134 admission:

- build `78e5f5f62addcc41d899445cdaa3afcba242c266` (the package's `SOURCE`), the same tree as the
  engineering commit `16259339e003b96f0fa41694337231dff8cc14c6`;
- package `isedraf_0.7.1~dev…_all.deb`, SHA-256
  `456a36cc5476b18d7a26a2e6f78edf247d5ad97c481dd8bb76c99a5431fc7e18`.

Each result was compared with an independent reading of the same host state, made as root without
ISEDRAF. First the host as it was; then with one temporary account whose minimum password age is 30
and maximum 10, created for the run and removed afterwards. The ISEDRAF store was moved aside before
the run and restored after it, unchanged.

The audit exited 2 (incomplete) in both runs: other areas of the run were not fully observed. That is
the completeness of the whole run, recorded here beside the results and not as the result of any
criterion.

The two fixture rows record behaviour that this host could not show and that a test covers.

The rows below are the public entries of `docs/development/verification/RESULTS.json`; the gate
`check-criteria-verification` requires each to say exactly what its row says.

| ID | Criterion | Version | Platform | Route | Scenario | Expected | Result | Measured | Summary SHA-256 |
|---|---|---|---|---|---|---|---|---|---|
| VER-0001 | ISE-ACCOUNT-006 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host | PASS | PASS | LAB_CONFIRMED | `d88623a90bff70b53f895d749803ea7b65d091ac3c41a9d3bed88491639cf6ea` |
| VER-0002 | ISE-ACCOUNT-006 | 1 | debian 12 amd64 | FULL_AUDIT | temporary account with minimum 30 and maximum 10 | FAIL | FAIL | LAB_CONFIRMED | `9bff0b9f90fbe9df7b32d90c1a42bee76a2cc824c4e91c813c7688256532cefd` |
| VER-0003 | ISE-STORAGE-002 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host | PASS | PASS | LAB_CONFIRMED | `879b958cd8ed4191e3cf8f7c35e90e5ca67b6ff2f8cd5be8d8fbac5273c186fd` |
| VER-0004 | ISE-STORAGE-001 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host | PASS | PASS | LAB_CONFIRMED | `018204866aac91dad4fcb3e3ea8cf7b20c5fe341a18e196539448a667fa313ad` |
| VER-0005 | ISE-STORAGE-002 | 1 | fixture |  | /dev/shm mounted rw,nosuid, without nodev | FAIL | FAIL | FIXTURE_ONLY | `e09d325c7a94ce4fea26b5070ff73e107fc7df23b6f648486ad61e0e1670ef9f` |
| VER-0006 | ISE-ACCOUNT-006 | 1 | fixture |  | minimum 30 above maximum 10 beside an account whose age cannot be read | FAIL | FAIL | FIXTURE_ONLY | `603e9852c0a32488b8807615a506d63f568248ad0171f0dc5248dc81dc6ac2e0` |

What the independent readings showed:

- VER-0001: 22 accounts compared, 9 without a limit, none without a shadow entry; no minimum above its
  maximum. ISEDRAF: PASS, "22 numeric comparison(s), 9 account(s) without a set limit".
- VER-0002: 23 compared, 9 without a limit; one minimum above its maximum, the temporary account with
  30 and 10. ISEDRAF: FAIL, naming that account with both values.
- VER-0003 and VER-0004: one `/dev/shm` line in `/proc/1/mountinfo`, per-mount options
  `rw,nosuid,nodev`; every active mount record of the run was read from `/proc/1/mountinfo`. ISEDRAF:
  ISE-STORAGE-002 PASS from `nodev`, ISE-STORAGE-001 PASS from `nosuid`, on the same mount.
- VER-0005 and VER-0006: `tests/test_criteria_d134.py`, at the engineering commit above.

The temporary account and its group were removed after the run, no shadow entry remained, the real
store's digest was unchanged, and the published 0.7.0 package was reinstalled.

## 2. Run summary at the top of the report, Debian 12 amd64, 2026-12-04

The six-line run summary (engineering commit `c6f05b42a99d9319835badc1a4f0db37e5bd2095`) on a
Debian 12 amd64 lab host, Standard Audit and Full Audit, Markdown and HTML, from the installed DEB
built from the dry-run tree `e3bbc4b8e003ac826e4255b8e2b84961f4ca1a2e` (package SHA-256
`88c4a6d1b91d96f05d72e5a2f4c27e60037d1b65589871ba5a6b433ec40d4c77`). Every number of the summary
was counted against the detail section of the same report and agreed, in both routes. The stores
were moved aside before the runs and restored after them, unchanged; the published 0.7.0 package
was reinstalled.

Two distinctions, kept as the owner set them:

- **Installed-package evidence.** The lab host ran tree `e3bbc4b8`. The committed tree differs only
  in the Baseline line when a stored evaluation does not verify; that case was shown with a fixture
  (one byte appended to a stored `results.json`), not from an installed package. The release
  candidate repeats it from the final installed package.
- **JSON.** The JSON report of one fixture store was byte-identical before and after the summary was
  added, with `collection_id` and `collected_at` pinned to the same values on both sides. That
  shows the summary did not change the JSON for the same inputs. It does not show that two separate
  renderings agree: at that commit they did not, because the inventory artifact took the render
  time. That is corrected separately (CHANGELOG, Fixed), and its own check opens the same snapshot
  twice.

## 3. The fourteen earlier criteria, from committed acceptance records (back-fill)

Rows VER-0007 to VER-0106 (design section 10). Each comes from a run already recorded in a committed
acceptance record, and from nothing else: the record says what ran, and the private evidence of that
run gives each criterion's result and reason. No host was run again for these rows.

Each row keeps the build that was measured, with that build's criterion version, the method of every
section the criterion reads and the digest of every access entry, as that build had them. Its current
validity is computed from those against the code now (design section 5), and `isedraf explain` shows
`NEEDS_RECHECK` beside a row whose dependencies changed since.

**Expected.** In the `RAN_NOT_VERIFIED` rows, the expected result is the result the committed record
accepted for that host, written without an independent reading: for ISE-PRIV-001, the lab account's
general grant (D-131); for the others, the host as found. It is not a confirmation. In the
`LAB_CONFIRMED` rows, it is the result that follows from the independent reading.

### 3.1 v0.6 acceptance section 5: build `92f579e`, Full Audit, 2026-11-24

From the installed packages built from `92f579ea9a6772274a48d93e234e7be0d053a286` (DEB SHA-256
`eccbd25efe6f6d94a3b30d35772516d2871bc969804c626e270e754f69addcd3`, RPM SHA-256
`403cd812ea01478c9f36598336c16001422c33734e1cbdd6e64ec4f7fe31e1c3`), on Debian 12 (DEB) and Rocky Linux
9.7 (RPM). Before the run, the host's live values were read as root outside ISEDRAF: `sshd -T` for the
SSH settings and `findmnt` for the `/dev/shm` options. Each value the snapshot recorded is the same as
that reading, so these eight rows are `LAB_CONFIRMED`.

| ID | Criterion | Version | Platform | Route | Scenario | Expected | Result | Measured | Summary SHA-256 |
|---|---|---|---|---|---|---|---|---|---|
| VER-0007 | ISE-SSH-003 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host | MANUAL_REVIEW | MANUAL_REVIEW | LAB_CONFIRMED | `d3988888fd304f2a096e3a2a2ce342b21bc726924dcf862cb08dc82aff9110f3` |
| VER-0008 | ISE-SSH-004 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host | PASS | PASS | LAB_CONFIRMED | `fa81c4c870823d4f9f77aeb1951b8e93959390f183ebc8e5178670866477a6ab` |
| VER-0009 | ISE-SSH-005 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host | NOT_APPLICABLE | NOT_APPLICABLE | LAB_CONFIRMED | `c7ed1cdf06171d600ae04f7d53d78195507bf02e18d72f92975edeb78b2252fd` |
| VER-0010 | ISE-STORAGE-001 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host | PASS | PASS | LAB_CONFIRMED | `744029de24cd3274ec2191cca52d97e90c8b09750a27e4eaef3ee2af5c0cf20c` |
| VER-0011 | ISE-SSH-003 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host | MANUAL_REVIEW | MANUAL_REVIEW | LAB_CONFIRMED | `1ee18be70744605faaf724feca22df71c23a5f16f4c6f1ae19d34b47a576e8d5` |
| VER-0012 | ISE-SSH-004 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host | PASS | PASS | LAB_CONFIRMED | `870fe6a76ee50d19ab3c996a428d44c3578c53dc0d79af9b2f27f858d4e59843` |
| VER-0013 | ISE-SSH-005 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host | NOT_APPLICABLE | NOT_APPLICABLE | LAB_CONFIRMED | `3f4e0263f6552cba3e6fce187d97ba20f8eb295fbfa4e4939b3af256e99e11b0` |
| VER-0014 | ISE-STORAGE-001 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host | PASS | PASS | LAB_CONFIRMED | `e8d88f19101afdd51a27f256103d287d8e4f5fa118c3ca228f1142b3e955cfe8` |

### 3.2 v0.6 acceptance section 6: release candidate 0.6.0-rc1, Full Audit, 2026-11-24

From the installed candidate built from `bf0c0a60e5a2262cf24604f64c00b41bf63adfab` (DEB SHA-256
`716d2e425fe4165e012f6a56176cc62ebde8fc591d753ce0ce605dbd69848f4a`, RPM SHA-256
`0253e7cba8782d3ccfe2346242b9b347ae465e5ba6b99bedfb283e0b80bd43f8`), after the upgrade from the
published 0.5.0, on Debian 12 and Ubuntu 24.04 (DEB) and Rocky Linux 9.7 and AlmaLinux 9.7 (RPM). The
record has no independent reading of these results, so the rows are `RAN_NOT_VERIFIED`. ISE-ACCOUNT-003
was at version 1 in that build.

| ID | Criterion | Version | Platform | Route | Scenario | Expected | Result | Measured | Summary SHA-256 |
|---|---|---|---|---|---|---|---|---|---|
| VER-0015 | ISE-ACCOUNT-001 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `e0b27f940244a07af43bcea004f2c2540bfd88b79b34be2fe8b010a5c153cf66` |
| VER-0016 | ISE-ACCOUNT-002 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `e794406d73e94755a9f5d4b698a34eea5dabbf3a1fcce13caf03337354d56c22` |
| VER-0017 | ISE-ACCOUNT-003 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `278815e02a18b2e384362a38ac2d547e6bbc4c97309a1683af17f73eda41d949` |
| VER-0018 | ISE-ACCOUNT-004 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `4e52fe25f0da870359fbc2636e88b6ca6884b1607f081e4845dc1a42d14934f1` |
| VER-0019 | ISE-ACCOUNT-005 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `3f5470660a173e8808ece247fd2583cea96214b024e635738e7e6f192b4bd0ab` |
| VER-0020 | ISE-AUTH-001 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `01345daa42a29302b31d216d3736e4acde09961507bfada7cdcd4f51a7e0b1c9` |
| VER-0021 | ISE-PRIV-001 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | FAIL | FAIL | RAN_NOT_VERIFIED | `babe4ae99785768f8af04a16220d3ed8955d8e04fe77828a6f9bff538d50f3cf` |
| VER-0022 | ISE-PRIV-002 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `02c0199a8295341e43064b1a19bc0e117608ac16747e17b73fbb4bdc30d0f7d6` |
| VER-0023 | ISE-SSH-001 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `978885764342e8ca2c76a8e624053b481af266f400dfe3f8172ede7597e5040a` |
| VER-0024 | ISE-SSH-002 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `187d247cc6b37814cd6689f5df222f625378527b67ee82ad5f8f82e19e297504` |
| VER-0025 | ISE-SSH-003 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | MANUAL_REVIEW | MANUAL_REVIEW | RAN_NOT_VERIFIED | `8c0504a917355492c203ac97f06f5419ca5b1d2238b6bbc68cdb229352f4dd01` |
| VER-0026 | ISE-SSH-004 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `a7a57805a2362ec61f9a36798f3b3579a588962630eb1936b076b0da094fe25b` |
| VER-0027 | ISE-SSH-005 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | NOT_APPLICABLE | NOT_APPLICABLE | RAN_NOT_VERIFIED | `ab34d2fd0881f7d95153803f5d4e1688890cdc7f56653899858c5117ba13ae35` |
| VER-0028 | ISE-STORAGE-001 | 1 | debian 12 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `f7729e31d3e33d9694517854d151293fc8b0d1fa31c12e4284814d5bd8a7f9d0` |
| VER-0029 | ISE-ACCOUNT-001 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `02e7eb258362576c67937cf6e1cc6143d3de229f1bc1a51adeb90a30e69220de` |
| VER-0030 | ISE-ACCOUNT-002 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `93d0419082e8e63a46e2834aaee60909afedfab11aa5ce08fc9ef8b755cbe6ee` |
| VER-0031 | ISE-ACCOUNT-003 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `9d6645f9cab16b78d446c1e7c53e6359f6bb2b5a2c062be99d721d9560f716b3` |
| VER-0032 | ISE-ACCOUNT-004 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `78929e8e89873e6ded0a4a5fed4386bbf1a5dbf00b4e168fe3377c43f77fe146` |
| VER-0033 | ISE-ACCOUNT-005 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `276026ebb4182dff4f4d7b32791e3d9bddb7f72359f2e233cc9cc291578d62c6` |
| VER-0034 | ISE-AUTH-001 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `b9f77f177143a4d1386c51aba94078d9a0c5d71afb54abcacb6e731e2c221477` |
| VER-0035 | ISE-PRIV-001 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | FAIL | FAIL | RAN_NOT_VERIFIED | `278b40a629ff8a736fc3b28a20db5a8f3345894da8d20612a02a73d2454a0630` |
| VER-0036 | ISE-PRIV-002 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `c9c6f516460690c1bfd29112c4e4f4dbd49a2799e1d20a62ba73bc7559c1e6bd` |
| VER-0037 | ISE-SSH-001 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `309648b14b62dd4f1d908b6eb17245e454e479d6983b2e4d7ae542ad6e47d272` |
| VER-0038 | ISE-SSH-002 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `786ea635dbc861c7f2380d7f5d7eeac96d4dbec5c83e37b7615ac6139a655777` |
| VER-0039 | ISE-SSH-003 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | MANUAL_REVIEW | MANUAL_REVIEW | RAN_NOT_VERIFIED | `796040b783fe779beef535aa4000248d8eef952ac853838ccb6205150f596ddb` |
| VER-0040 | ISE-SSH-004 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `c5e0f96e7093213689f0dcf747a1fafafe8e420bbcc785a57680237a8759f417` |
| VER-0041 | ISE-SSH-005 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | NOT_APPLICABLE | NOT_APPLICABLE | RAN_NOT_VERIFIED | `8729c44fab79c6b130d6613f696e018c2bbcc8dcb832a706e682a91dbc62885a` |
| VER-0042 | ISE-STORAGE-001 | 1 | ubuntu 24.04 amd64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `53a5da7d89085525747b92bc1179390e29ba12ae1177098fcd115b241604e995` |
| VER-0043 | ISE-ACCOUNT-001 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `3e2af162d1d6e34196135b16d9fb9bc9944dfd8734040da07cbae0c52e139f41` |
| VER-0044 | ISE-ACCOUNT-002 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `de5c1443ba425562b413305e740890bebd93414250d4801cc6bfa0ef948c3c14` |
| VER-0045 | ISE-ACCOUNT-003 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `a5d93477d801ea1ad6bdff83aea7e18d4f028b86f9167fec260ce7d029c9e3f5` |
| VER-0046 | ISE-ACCOUNT-004 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `b621c9449ecd9c40c67c468b303dcd4cf5a9c932855f6036e9768bb04182e1bc` |
| VER-0047 | ISE-ACCOUNT-005 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `f57e8962bcc117fa31ba607c560adaf5f785bce80d208d369cef58b4076f1c4a` |
| VER-0048 | ISE-AUTH-001 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `fa0a996ce35da48e78c3ffbbb088dcabc710a85eba19c17bef8a288bb94b5309` |
| VER-0049 | ISE-PRIV-001 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | FAIL | FAIL | RAN_NOT_VERIFIED | `5cab8fa399866b1ec1b235ffa4e4058f5b263e2a79553659a176f26e1c9bc27d` |
| VER-0050 | ISE-PRIV-002 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `68cef932299d03f176010f20e68cf0113f5a7c506cf204aabf2a87748ed43bda` |
| VER-0051 | ISE-SSH-001 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `09a0d3bc5ae4dc16436c54d27de2f502d780ea3eaa9727c6c1f7517d52416db5` |
| VER-0052 | ISE-SSH-002 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `568864a640d05b163671fd80eed5cb88862909f4939a5b7bf5108d94d74d676d` |
| VER-0053 | ISE-SSH-003 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | MANUAL_REVIEW | MANUAL_REVIEW | RAN_NOT_VERIFIED | `44a8a20270e9386789b218829d5d079ebe393fd5fb9f0cf3cb0228504b708ee2` |
| VER-0054 | ISE-SSH-004 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `2c60ac1745a5c44c3f6630277677eb8028562577c4913416d23af2f6a341a37d` |
| VER-0055 | ISE-SSH-005 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | NOT_APPLICABLE | NOT_APPLICABLE | RAN_NOT_VERIFIED | `ac5a43da09fe921456ff96d674b1a8fa66f112d6049bec1a353c6de5633fefa4` |
| VER-0056 | ISE-STORAGE-001 | 1 | rocky 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `592f30c8e1fb213817fc6c4070d1139c03abdb03782ad9de65f7aee6b3c94118` |
| VER-0057 | ISE-ACCOUNT-001 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `4128150b19f9098dc5f66e52ef96d126e8f4b89b13c41687f8b2a0e08dbef9fa` |
| VER-0058 | ISE-ACCOUNT-002 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `12132ec466964b4b5ad039d1a1ed02a4b59ca0f23aca56381c36cfa8756b30de` |
| VER-0059 | ISE-ACCOUNT-003 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `32915f59965cd267b769d0e587429f1812115813be95aea31550577d2f1f23f9` |
| VER-0060 | ISE-ACCOUNT-004 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `56c7af3f1e4c9dbd69b47cb78c7d0a1134791a98e580a561b9e09319dac8d5b6` |
| VER-0061 | ISE-ACCOUNT-005 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `f96c2d63e2b30d0a28dc6aa7cce7f60de9a7c88aa1ebf71a0460b7c959d334ae` |
| VER-0062 | ISE-AUTH-001 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `888959a289d683e4b263b0bc136119b40e45e53947f693757bc7d491cb076c28` |
| VER-0063 | ISE-PRIV-001 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | FAIL | FAIL | RAN_NOT_VERIFIED | `6ff46b5abaf5af6b73ae92ef9f25640d1bbb08537b9e896fb4162f0f03b2a225` |
| VER-0064 | ISE-PRIV-002 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `91158bfd5ae122be61d6681c03ab86b54987342fe407ea17df61d7e46416e952` |
| VER-0065 | ISE-SSH-001 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `21493f8a84901c75c06568e5ad212a742f574c36e19900d3e6d6b1605c226c24` |
| VER-0066 | ISE-SSH-002 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `363f83fc46ac27125537f4106a48bd35728b5514802de8f820c0d470f3c9c209` |
| VER-0067 | ISE-SSH-003 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | MANUAL_REVIEW | MANUAL_REVIEW | RAN_NOT_VERIFIED | `b0ede0edc802373c8f4589c6bf60d47222c120c103532fa4545e57d6c65b2914` |
| VER-0068 | ISE-SSH-004 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `5a0553cf996cbb8a9c470f6c58a529cb4bb9499f4ed584b736332ad0bf8ef1a6` |
| VER-0069 | ISE-SSH-005 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | NOT_APPLICABLE | NOT_APPLICABLE | RAN_NOT_VERIFIED | `30f9469c1156da49f6962d018433bb6e0819d87708ac8ca4dc89414d59e8b01a` |
| VER-0070 | ISE-STORAGE-001 | 1 | almalinux 9.7 x86_64 | FULL_AUDIT | unchanged host after the upgrade from 0.5.0 | PASS | PASS | RAN_NOT_VERIFIED | `e9b9311c2f25913e3e09e3ec318036c971340c5525a916af9138e89416a22f95` |

### 3.3 v0.7 acceptance section 5: Standard Audit on nine platforms, 2026-11-28

From the source tarball of `e18f54cf4d49fdb69c279f330a7b3b5afc5bd185` (SHA-256
`a64ed10319e818ee37dab9a51711c56238c5391f048fd54882e3091a15dd5829`), unpacked and run as a normal user
with its own empty state directory. The architecture is written as each host's package manager names
it. Rows are written for the four criteria whose minimum route is the Standard Audit. The ten Full
Audit criteria were NOT_EVALUATED there because of the route, which says nothing about the criterion
itself, so they get no row. There is no independent reading, so the rows are `RAN_NOT_VERIFIED`.

| ID | Criterion | Version | Platform | Route | Scenario | Expected | Result | Measured | Summary SHA-256 |
|---|---|---|---|---|---|---|---|---|---|
| VER-0071 | ISE-ACCOUNT-001 | 1 | debian 12 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `87602fc701dd3958f0c7fc1114b4bd26f9f98bfd1e3d0cb3b60e978f9ebaeeea` |
| VER-0072 | ISE-ACCOUNT-003 | 2 | debian 12 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `83b0bdb5d59bcd92d926c36411ab48c41d2453bef7325811e4a92639931b5376` |
| VER-0073 | ISE-ACCOUNT-005 | 1 | debian 12 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `681a5efc3d732ac1334acbd8a340bbbfab7932d93241ed47c7a7db3198bb2584` |
| VER-0074 | ISE-AUTH-001 | 1 | debian 12 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `10470038567adf18297952f5491f448653642fb73ba0c33c46db777958ea90fd` |
| VER-0075 | ISE-ACCOUNT-001 | 1 | ubuntu 24.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `c71674e4a7df390205d2a5ab3b09a9ff925a9d0537b2351c3b7bc37512357390` |
| VER-0076 | ISE-ACCOUNT-003 | 2 | ubuntu 24.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `e7e5a8c3eca43b01cbf1b769e13a89f86ad3d33a1dc8f2f1080f630350795a8b` |
| VER-0077 | ISE-ACCOUNT-005 | 1 | ubuntu 24.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `dffd650c69c82e11950477527df2fb560943a094e236d210ee4a489ab64570c3` |
| VER-0078 | ISE-AUTH-001 | 1 | ubuntu 24.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `97589ceb030d502e5a0d8066e9b716742b5572003de180187968ecf0de20a69f` |
| VER-0079 | ISE-ACCOUNT-001 | 1 | rocky 9.7 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `97c3ce54f480279efed6570e5b54958cd53aa9e1442f1acda50a66caa34e720e` |
| VER-0080 | ISE-ACCOUNT-003 | 2 | rocky 9.7 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `f7a5d855618e1a578450bd6d9c133a6fbd48bd75a9fd20c3f5cf51e3eb5e3d59` |
| VER-0081 | ISE-ACCOUNT-005 | 1 | rocky 9.7 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `0a61610218bca74812dc3cc5cf4b6f71729e9681bc55e6dfb152685f5aae50fe` |
| VER-0082 | ISE-AUTH-001 | 1 | rocky 9.7 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `2340148ec04b14ea67d4a1738b4d32a0661fc1d4ef3dcad5a56b25acfe9030da` |
| VER-0083 | ISE-ACCOUNT-001 | 1 | almalinux 9.7 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `63bea62be74ff7436aa06db51b1ef41fb0e86b9effed2b0a39df945914a423c3` |
| VER-0084 | ISE-ACCOUNT-003 | 2 | almalinux 9.7 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `90bfe6b7b22245883cbecc3d77d8f84466c6aada1030ea2249be549a5d5eabde` |
| VER-0085 | ISE-ACCOUNT-005 | 1 | almalinux 9.7 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `69bc1ea6cd529a34bf9d7f273e227e0c94c98f69e5efa59456312e775fae162f` |
| VER-0086 | ISE-AUTH-001 | 1 | almalinux 9.7 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `5557cd89458d06ed9761da398ffc4d6df3e8f61a142fad709d042a346d700fba` |
| VER-0087 | ISE-ACCOUNT-001 | 1 | debian 13 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `ae10af84799dc80de42874e4581b0b8ffea8c0e8a3cad9c8d0911bc150e11dea` |
| VER-0088 | ISE-ACCOUNT-003 | 2 | debian 13 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `b9c6ca4a0540f208d3c5dbc1b5236f19b487cf92535199a9e87725f47ebe6c68` |
| VER-0089 | ISE-ACCOUNT-005 | 1 | debian 13 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `520c7a943d20ac669aa120a30e019d9666309384e3d19a078902f6a4383d7343` |
| VER-0090 | ISE-AUTH-001 | 1 | debian 13 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | NOT_EVALUATED | NOT_EVALUATED | RAN_NOT_VERIFIED | `c384ee1c390520feefb3d115742271997ddc69ffb597efcc9fc9a66851f48980` |
| VER-0091 | ISE-ACCOUNT-001 | 1 | ubuntu 26.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `6f6465a83809438d8fef96a5bd22a5a54c1b0d1918ccf4d512822415a99525b6` |
| VER-0092 | ISE-ACCOUNT-003 | 2 | ubuntu 26.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `c1facc5a0c7e494f2329e5f73bc08a616c2b794dd49e26fdfc932d84f56d23b3` |
| VER-0093 | ISE-ACCOUNT-005 | 1 | ubuntu 26.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `f35e8b56e2b85c349e4c28be9541c715ef8d899ad52124c3c6830296d412377f` |
| VER-0094 | ISE-AUTH-001 | 1 | ubuntu 26.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | NOT_EVALUATED | NOT_EVALUATED | RAN_NOT_VERIFIED | `db08aaedc0fabca2e8903fb5710973cdf6fcf96d5b4d71c2d8b9849f734ec7db` |
| VER-0095 | ISE-ACCOUNT-001 | 1 | ubuntu 22.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `75301e27cef5d9696f8251b26dba24786e715ae71c4907c171f9e93fd9b62f48` |
| VER-0096 | ISE-ACCOUNT-003 | 2 | ubuntu 22.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `70d5ab6765441b1bcfe18e3d81097a7c5528cc552e70d5a0cfe16cd3d31c9a33` |
| VER-0097 | ISE-ACCOUNT-005 | 1 | ubuntu 22.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `43a61e8e89acf3d1a08c9944ceb104c4178df7cca6ed41d0d61a7ceff5030fbe` |
| VER-0098 | ISE-AUTH-001 | 1 | ubuntu 22.04 amd64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `c8c5dff50ebb9654712be9d0da5d1706204c6b44158c97bc8f5bb4acde78b0b2` |
| VER-0099 | ISE-ACCOUNT-001 | 1 | almalinux 8.10 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `b2cf9039427eb0e91a351e33bb49d5c194fd2fea6a454c112f481bc981fb13b2` |
| VER-0100 | ISE-ACCOUNT-003 | 2 | almalinux 8.10 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `83f21de967b1bcb89bdd7c4620667ea80f435db2cdb440fde52756ddcd4e9b4b` |
| VER-0101 | ISE-ACCOUNT-005 | 1 | almalinux 8.10 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `33770d15e599e6925fd3001d84a9a06f9a613638a9433289adde4f80e5c954cf` |
| VER-0102 | ISE-AUTH-001 | 1 | almalinux 8.10 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `35e7ba2293c84faaaef9ff7357480594b039198e023bc969d1221ed56273c62d` |
| VER-0103 | ISE-ACCOUNT-001 | 1 | opensuse-leap 15.6 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `efe0dabea1b93f877398bab8ecaf7edac50e20d5622d7b1063d1431e768e1138` |
| VER-0104 | ISE-ACCOUNT-003 | 2 | opensuse-leap 15.6 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `9dd389d6857351a40dd471371cfe1395061a1a958c08eda7a97df2b0c55080fd` |
| VER-0105 | ISE-ACCOUNT-005 | 1 | opensuse-leap 15.6 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `f9dc0e29feef2c0712f8e83afa9ab24b862522365685b76f3a70501389b1dac2` |
| VER-0106 | ISE-AUTH-001 | 1 | opensuse-leap 15.6 x86_64 | STANDARD_AUDIT | unchanged host, tarball run as a normal user | PASS | PASS | RAN_NOT_VERIFIED | `cfb47c9d05747b0e170ec670959db4b32bd06f8063bf5b3decd1dac1a8b320bb` |

## 4. Before the release candidate: the full falsification run on `9a630dc`, 2026-12-05

On the build VM, on the engineering commit `9a630dc58810da82f857d1a34bf37fdf04ec2b9d` (tree
`b28535266bc2958d5421561f4415c41b8daaaed7`), before the candidate was cut: 631 injections executed
and detected, 2 declared skips (subject not present in this checkout), and one unexpected
non-firing.

- `AUTH-031 the report stops saying Match is not resolved`: `HARNESS_ERROR`. Its mutation anchor
  was not found, because the time synchronization area had added an entry to the same line of
  `lib/isedraf/report/sections.py`. The tree was never mutated, so that run did not test this
  behaviour of the report.
- The anchor was updated in `f84d41369273c55197454297b86811fafed4b855` (harness only). Run alone
  through the harness's own `inject()` on that tree, the injection applied and was detected, and
  the tree was clean afterwards.

The full falsification run that counts for the candidate is the one on its exact tree (section 5).

## 5. Release candidate 0.7.1-rc1: results

Candidate commit `068f99ff4d0038aaf52e841718672466b2e32b3c` (tree
`c354a7912b8b1a194e88cef168a86b0f391d0137`, 2026-12-05). Packages built from that commit: deb
`isedraf_0.7.1~rc1_all.deb` (sha256 `38c5e681…`), rpm `isedraf-0.7.1-0.rc1.noarch.rpm`
(`0f5deb86…`), source tarball (`95691d97…`). Each host recorded `068f99f` as the installed
package's source commit. Evidence `rc1-071-068f99f-20261205`.

**Full falsification on the candidate tree: clean.** 632 injections executed and detected, 2
declared skips (subject not present in this checkout), 0 unexpected non-firing, exit 0. The
injection `AUTH-031 the report stops saying Match is not resolved`, a `HARNESS_ERROR` in section 4,
fires.

**Installed DEB and RPM, upgraded from the published 0.7.0.** Each host was a lab VM with its real
system store moved aside, restored at the end with its hash unchanged, and the candidate left
installed until the original package was put back.

| Host | Package | Upgrade from 0.7.0 | Evaluation that does not verify | `explain` "Verified on" | 80-column sweep |
|---|---|---|---|---|---|
| Debian 12 | DEB | PASS | PASS | PASS | 125 cases, 1 VIOLATION |
| Ubuntu 24.04 | DEB | PASS | PASS | PASS | 125 cases, 1 VIOLATION |
| Rocky Linux 9.7, SELinux enforcing | RPM | PASS | PASS | PASS | 125 cases, 1 VIOLATION |
| AlmaLinux 9.7, SELinux enforcing | RPM | PASS | PASS | PASS | 125 cases, 1 VIOLATION |

What each column means:

- **Upgrade from 0.7.0.** The published 0.7.0 wrote an isolated system store: Full Audit,
  evaluation, baseline approval, a second Full Audit and evaluation (42 files, 3 ledger records).
  After the candidate was installed over it:
  - every 0.7.0 file is unchanged, and the 0.7.0 ledger is a byte prefix of the ledger after the
    run;
  - `sudo isedraf list --all` reads the store, and the installed `verify_store` reports no problem;
  - the 0.7.0 run reports `NO_EVALUATION` (report schema 8);
  - a new Full Audit and evaluation give sixteen results, the same on all four hosts: 13 `PASS`,
    `ISE-PRIV-001` `FAIL` (the lab VMs' passwordless sudo rule), `ISE-SSH-003` `MANUAL_REVIEW`,
    `ISE-SSH-005` `NOT_APPLICABLE`, 0 `NOT_EVALUATED`;
  - they compare with the 0.7.0 baseline (`COMPARED`; accounts, host identity, login policy and SSH;
    no method change, no change row);
  - the time synchronization area is `COLLECTED` on Debian and Ubuntu, `PARTIAL` on Rocky and Alma
    (`chronyc` is not run under SELinux enforcing).
- **Evaluation that does not verify.** As the last step, on the test store, one byte was appended to
  the newest evaluation's `results.json`. The report (Markdown, JSON, HTML) exits 2. The Baseline
  line of the run summary reads "none shown, because the stored evaluation ... does NOT verify (1
  problem)"; `baseline_comparison.status` is `NOT_SHOWN`; the Baseline comparison never says "not
  evaluated"; the HTML says "does NOT verify".
- **`explain` "Verified on".** `isedraf explain` of ISE-ACCOUNT-006, ISE-ACCOUNT-003 and ISE-SSH-003
  from the installed package prints "Verified on" with the same matrix digest (`7aea7e19d7ff`) on
  all four hosts. ISE-ACCOUNT-003 shows its four `NEEDS_RECHECK` rows. The RPM installs
  `/usr/lib/isedraf/catalog/verification.json` as a program file, not as documentation.
- **80-column sweep.** Every command and case on both routes, 125 per host. The sweep reported the
  same single `VIOLATION` on every host: `isedraf explain ISE-ACCOUNT-006`, one line of 120 columns.
  It is the manual check command, alone on its line and whole in backticks, so that an auditor can
  copy it unchanged:

  ```
  `awk -F: '$4 != "" && $5 != "" && $4 != -1 && $5 != -1 && $4+0 > $5+0 {print NR": "$1" min="$4" max="$5}' /etc/shadow`
  ```

  The product's own width rule (`summary.within_terminal`) allows a whole value in a code span
  alone on its line; the sweep script's rule is narrower (one value without spaces). The owner
  accepted this line as a named exception on 2026-12-05 and the candidate stays 0.7.1-rc1. The
  sweep result above is kept as reported. Aligning the sweep script with `summary.within_terminal`
  is backlog after 0.7.1.

**Python 3.6.** On AlmaLinux 8.10 with only `platform-python` 3.6.8, the installed RPM gave a PASS on
the Standard Audit:

- audit 2, evaluate 0 (16 results: 4 `PASS`, 12 `NOT_EVALUATED` with their reasons), the reports 2,
  `isedraf verify` 0;
- a second run left the first run's bytes unchanged, and `isedraf verify` gave 0 again;
- `list`, `help --all` and the `explain` of all sixteen criteria ran, with no traceback;
- `method/runtime.json` reads CPython 3.6.8, and no bytecode was written.

`sudo isedraf audit` exits 70 and names the missing `/usr/bin/python3`, as documented.

Every check listed for the candidate is recorded. Releasing 0.7.1, its tag and its publication
remain the owner's acts.

## 6. Release 0.7.1

Owner GO 2026-12-05. Version only, from 0.7.1-rc1 (`068f99f`) and the commit that records its results
(`6390a62`): VERSION and ENGINE_VERSION 0.7.1 (DEB 0.7.1, RPM 0.7.1-1). No runtime semantics,
evidence schema, collector or criterion changed since `068f99f`. Verified on the build VM by
`make check`, and by the packages of the release build. The packages built from the tag are checked
before publication.
