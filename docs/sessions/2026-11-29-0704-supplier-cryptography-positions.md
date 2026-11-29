# 2026-11-29 — A position on each supplier's cryptography

**Done.** One change landed on `main`, through the commit hooks:

- **`takestock.nocontrol`**, a new module (`docs/DISPOSITIONS.md`,
  *Cryptography the organisation does not control*). An outside provider
  sets the cryptography on its own endpoints, so a finding there is not
  fixed the way one on the organisation's own machines is. `build(assets,
  summary, target)` turns the profile's `third_party:` entries into a
  position on each supplier:
  - a ranking by evidence: carries recorded information sharing, then
    measured in the observation, then only named;
  - which of five levers apply given the supplier's class (a setting the
    organisation controls, buying a control the supplier sells, the
    agreement, designing around the supplier's leg, accepting it on
    record), and when each can next be pulled;
  - a register of the available levers ordered by when they close, gaps
    with their counts and denominators, and requirements for a
    procurement.

  Hosts are put to suppliers with the `falcon_dns` reader's own tables, so
  the two never disagree about who a supplier is, and a host under the
  organisation's own domains is never credited to a supplier. Every name,
  description and sentence comes from a replaceable `Wording`, so a caller
  can write in its own voice while the structure and counts stay the same.
  New profile fields on `third_party` entries: `supplier_class`,
  `class_basis`, `class_reason`, `levers`, `lever_gap`
  (`docs/TARGET-PROFILE.md`).

**Checked.** `make check` passed. The module's 45 tests use
invented suppliers under the reserved example domains, with dates in the 2030s.
Three deliberate faults were put into the code (miscounting flows, crediting
a host under the organisation's own domain, giving a provider that sells on
fixed terms the agreement lever), and each turned a test red; the second
first survived, so a test was added for it. A second reviewer read the
change for meaning before it was committed.

**Left.** Nothing owed from this change. One behaviour to know: a `window`
value the module does not recognise reads `not-established` with no basis
recorded, rather than being guessed.
