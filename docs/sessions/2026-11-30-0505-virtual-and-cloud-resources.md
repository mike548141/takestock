# 2026-11-30 — Virtual and cloud resources in the configuration register

**Done.** One change landed on `main`, through the commit hooks: the
configuration register now models what software runs on or keeps data in
where the hardware beneath it is not the organisation's to see.

- A **Platform and Storage** family: `Container Platform`, `Storage` (with a
  `storage_kind` of `block`, `object`, `file` or `backup`) and `Platform
  Service`. It is kept apart from Hardware, which stays the register's count
  of machines, so a bucket is never counted as one.
- **Cloud Region** and **Cloud Account** in Location.
- A **`substrate`** attribute saying whose hardware is beneath an item
  (`physical`, `virtual-own`, `virtual-provider`, `provider-run`), and
  **`resource_id`** with a `resource-id` alias kind, matched after estate
  names and before hostnames.
- Relationship ends may name several families or classes, so `runs-on` can
  join a virtual machine to its host or a container platform to its virtual
  machines, and a Cloud Account `contains` its resources.
- A reader marks a row as a cloud resource in `extra`; the
  `azure_resource_graph` reader now does, so its storage accounts, disks,
  snapshots and backup vaults become Storage items and its key vaults
  Platform Service items, each in its subscription's Cloud Account.

**Checked.** The full suite passed, with new tests on
synthetic Azure rows: one storage account's two rows make one item, nothing
in the new family is counted as a machine, each resource is contained in its
subscription once, and a class the schema does not declare is refused. A second
reviewer read the change for meaning and accuracy before it was committed.
It found four places where the documentation did not match the code: the
Virtual Machine exception to the refused classes, two row tables missing the
cloud row, and the match order of the new alias kind in the schema and the
guide. All four were fixed before the commit.

**Left.** No reader yet populates Container Platform or Cloud Region, and no
`part-of` link is drawn from a disk to the machine it is attached to.
