# 2026-12-08: estate boxes: owners, ids, checks and support dates

One change to the estate-box composer and the OpenShift export reader.

**What changed.**

- *Whose pod it is.* The reader matches a pod to a workload by the name that
  kind of workload gives what it creates, and by the owner's kind where the
  export has an `OWNERKIND` column. A name that only extends a workload's name
  no longer matches. The composer draws running pods of an owner the workloads
  export does not list in one box per owner, counted once.
- *Nodes.* A machine is a cluster's node when the cluster's export lists it,
  not by its name alone. A node and its physical copy are in the cluster's
  environment. Pods are drawn only on node machines that are not powered off,
  and a declared `home` that the power state contradicts is a warning.
- *Files.* The reader reads marked and UTF-16 files, tabs, `oc` warnings and
  joined tables, and reports any part of a file it cannot read as a gap.
- *Declarations.* The new `estate_declaration.py` checks a whole declaration
  before drawing and holds templates to a box's own fields.
- *Ids and counts.* Things that would share a box id are told apart. A count
  whose source was not read is empty.
- *Dates.* An extension a vendor sells is `extOffer`, apart from `ext`, which
  is left for an extension a caller knows it holds. `docs/ESTATE-BOXES.md`
  defines each date field. A lifecycle line's dates are now read in
  `lifecycle.py` (`line_dates`, `windows_dates`), and the composer and the
  vSphere reader share one guest type lookup.
- *Data.* The OpenShift releases in the lifecycle table with a paid Extended
  Update Support term carry its end date, from endoflife.date.

**Checked** in the worktree: ruff, mypy, the guard, and the test modules for
what changed.

**Left.** Without `OWNERKIND`, an operator's resource with exactly a
statefulset's or daemonset's name cannot be told from it. A slow regular
expression in a declaration is still slow: declarations are trusted, and the
guide says so.
