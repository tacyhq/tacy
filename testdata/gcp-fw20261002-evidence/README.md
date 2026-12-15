# Google's TDX firmware of 2026-10-02: what RTMR0's changed events are

Evidence for the verifier's 2026-10-02 c3-standard-4 set (`verifier/measurements.go`, `mrtdGoogle20261002`).
Recorded 2026-12-15 on throwaway VMs running a stock guest that dumps fw_cfg and the ACPI tables: c3-standard-4 in
us-central1-b (a host on the 2026-07-31 build) and in us-central1-c (a host on the 2026-10-02 build). Diffs, decodes
and hashes only: neither the firmware images nor the raw table blobs are here.

- `out-c3b2/` (2026-07-31) and `out-c3c2/` (2026-10-02): `blob-decode.txt`, the fw_cfg table loader decoded and the
  tables blob split into tables; `fwcfg.sha384`, every fw_cfg item's sha384. RTMR0 events 8, 9 and 10 are the sha384
  of `etc/table-loader`, `etc/vanadium/acpi/rsdp` and `etc/vanadium/acpi/tables`
  (`TestGCPFirmware20261002FwCfg` checks them against the recordings).
- `diff-c3-measured/`: the tables of that measured blob, disassembled, old build's host against new. Only the DSDT
  (the PCI root bridge's I/O windows in `_CRS`, `_BBN`/`_PXM` replaced by `_ADR`, constants turned into buffers; no
  new methods, no `OperationRegion`, `_OSC` or `_DSM` change) and the RSDT's table offsets differ; `summary.txt`
  lists every table.
- `diff-c3/`: the same tables as the guest installs them (also SSDT1, the firmware's TPM table: its compiler version
  only).
- `diff-c4/`: c4-standard-2's DSDT on the new build against c3-standard-4's on each build. This is not a comparison of
  c4-standard-2 between the builds; that is still to do, so c4-standard-2 isn't pinned on the 2026-10-02 build.
- `firmware-module-diff.txt`, `firmware-module-sizes.txt`: the module lists of Google's two published firmware images
  (the files whose sha384 the endorsements name): 120 of 124 modules differ. RTMR0 event 1 is the sha384 of the first
  128 KiB of the image (checked by running against the images, which aren't here).

What RTMR0 doesn't cover: after the tables are measured, the firmware's table loader patches 41 DSDT bytes (the PCI
windows) and the FACP's pointers with values from two vendor loader commands of the host (`0x80000003`,
`0x80000004`, not decoded), the same way on both builds. Those values are host input, unmeasured.
