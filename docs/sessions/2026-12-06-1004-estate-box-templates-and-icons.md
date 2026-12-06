# 2026-12-06 — estate boxes: templates and icons per kind of box

A queue-run session, run on Opus, made one change here through a worker in a
worktree of its own: the commit *Estate boxes: templates and icons per kind
of box*. The orchestrator read the diff and the worker's report, had the
change read for meaning by a reader that wrote none of it, and landed and
pushed it.

**What changed** (in `src/takestock/estate_boxes.py`, the OpenShift export
reader, `docs/ESTATE-BOXES.md` and their tests):

- A declaration can say what each kind of box shows. `subs`, `roles` and
  `facts` are templates over the kind's fields (`str.format`, plus
  `{label!l}` for a lower-case first letter and `{n:one|many}` for a count
  and its word). A template may be a list of parts; a part whose fields are
  all empty is left out. A field the kind does not have stops composing with
  `TemplateError` rather than drawing a blank. `icons` gives each kind an
  icon over generic defaults.
- New declaration keys: `guest_software` (a guest type to software ids), a
  group's `member_sw`, a cluster's `node_sw`, a sub and role for recovery
  copies, `fate`, `role` and `icon` per host cluster with `cluster_defaults`,
  `strip_min`, `hide_idle_namespaces` and `workload_kinds`.
- Pod and container ids carry the namespace (`pod/<cluster>/<ns>/<pod>`), so
  two pods of one name in different namespaces get separate boxes. The
  OpenShift reader reads a deployment config's images only from its own
  namespace's pods.

**Checked.** `make check` in a worktree before the commit: guard clean, ruff
and mypy clean, the whole test suite passed. The contributor's pre-commit
check passed on the staged change and its message.

**Left.**

- A namespace holding only pods with no owner reads "0 workloads": the
  composer counts controllers. Counting bare pods is a small change with a
  synthetic test.
- The composer does not yet emit `view` words for alternative links, which
  the estate-map renderer can draw.
- A cold review of the composer and the OpenShift reader, from the commit
  that added the reader to this one, is owed and not yet run.
