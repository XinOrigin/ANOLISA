# Raw OS Skills package

The raw package is produced from the tracked Skill payload and the filtered
release manifest.  release_catalog.py treats only TOML tables rooted at
adapters as adapter declarations.  Tables such as [metadata.tools] and
[metadata.adapters_notes] remain byte-for-byte in the filtered manifest,
including ordinary skills keys.

Adapter parent tables use [[adapters]].  Their child entries use
[[adapters.openclaw.skills]] or [[adapters.hermes.skills]].  Each child is
validated against its parent framework and is retained only when its Skill
name is in packaging/released-skills.txt.

layout.toml defines the archive contract.  The generated component manifest
contains both user and system install modes and places each framework adapter
under {datadir}/adapters/os-skills/<framework>.
