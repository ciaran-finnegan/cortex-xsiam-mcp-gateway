# Blue Team Agent

Design drafts for an agent that uses this gateway to support incident
response, threat hunting and exercises. These pages are not listed in
`docs/SUMMARY.md`, so the documentation site does not publish them.

| Page | Contents |
| --- | --- |
| [Requirements](REQUIREMENTS.md) | Stories, measures and open questions |
| [Landscape](LANDSCAPE.md) | Products, open-source projects, standards and benchmarks, checked on 5 December 2026 |
| [Design](DESIGN.md) | Two phases around one incident record, smallest part first: playbooks with no new code, then a thin shared record, then the harness. Record model, indicator register, controls in each phase, phase 1 measures, build order, story coverage and decisions needed |

The phase numbers in the requirements order stories by interface. The phases
in the design order the build by how much runs without a person. The design's
story coverage table joins the two.
