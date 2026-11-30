# 2026-11-30 — Store-once observation archives

**Done.** One change to `takestock.obsarchive`, through the commit hooks:

- **Store-once.** A member of the heaviest tier (`evidence/`, `cmdb/`) whose
  bytes another archive on this machine already stores is recorded as
  held there (`held_in`, the holder's stamp) rather than stored again. Its
  entry keeps its path, size, time and hash. The lighter tiers are always
  stored in a run's own archive, so the light view never needs another
  archive. `extract` fetches a held member from its holder and checks its
  hash; `archive_matches` checks that the holder's manifest entry lists
  those bytes as stored; `check_shape` reads `held_in`. `archive_past`
  stores once by default and keeps a folder that differs from an archive
  others hold members in, rather than rewriting that archive; `held_by`
  names those others.
- **`repack`** rewrites archives written without store-once, oldest first,
  one at a time: written beside the old file, read back in full and checked,
  then swapped in. It stops, leaving the archive as it was, at one it cannot
  rewrite safely: not beside the manifest, a hash that differs, too little
  disk left for `min_free`, or a failed check.
- **`register_light_prefix`**: a family of files sharing a leading path can
  join the first tier, as a single file name already could. A prefix may not
  reach into the heaviest tier, whose members may be held elsewhere.
- **One manifest read per listing.** `observations()` read the manifest
  again for every archive once a light file was registered; it now reads it
  once per call and hands it down to `unpacked` and `extract`.
- The manifest schema is now `takestock.observation-archive/2`. A version 1
  manifest is raised to it when next written holding a held member; another
  tool's schema name is kept.

**Checked.** New tests on synthetic observations in
`tests/test_obsarchive_store_once.py`: a held member is left out of the
second archive and read back from the first, through a named second folder
too; a missing holder stops only a full read; a held hash the holder does
not store is caught by the check and by `extract`; the shape check; the
schema rule; an archive others hold members in is not rewritten; nothing
is held in an archive that is not on this machine, by `archive_past` or by
`repack`; `repack` shrinks an archive, keeps every member readable and is a
no-op the second time, and stops, changing nothing, on too little disk, on
an archive whose hash differs from the manifest, on one not beside the
manifest, and on a member whose hash differs (removing its partial file);
a listing reads the manifest once; a light prefix is stored and unpacked
with the results, including one registered after unpacking, and one that
reaches into the heaviest tier is refused. The existing archive tests pass
unchanged. A second reader read the change for meaning before it was
committed.

**Left.** No command line yet runs `archive_past` or `repack`; both are
library functions.
