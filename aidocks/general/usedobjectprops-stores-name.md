---
name: usedobjectprops-stores-name
description: usedObjectProps stores the property NAME in both dialects, not an index; a len2 back-reference reads as a plausible integer, so the index reading failed quietly
metadata:
  type: reference
---

The `usedObjectProps` tail table stores the property name in both dialects, not an index into the owner's property table. A `len2` back-reference is a single encoded value, `2 * index + 1`, so a name written as a back-reference reads perfectly well as an integer and the tail still lands exactly on EOF, which is why the index reading was a quiet bug.

The giveaways were statistical and semantic: all of Manamon 2's 6,523 values are odd, which chance would not produce, and read as indices they rendered as `menu_properties_object::prop[11939]` while that placeholder still counted as "resolved". Read as strings, nearly all name a real property of their exact owner.

Classes that share a name across namespaces (globally and in `rhythm`) are paired by position as `ReadInner` reads them, not by name, and type names render qualified (`rhythm::sound_pool`) where the namespace is not empty.

**Why:** a field that parses to EOF can still be the wrong field, and a resolver returning a placeholder is not resolving ([[a-resolver-returning-a-placeholder-isnt-resolving]]).

**How to apply:** `usedObjectProps` is last, so it must finish exactly at EOF, which transitively validates every field width upstream ([[layers-self-verify]]). Related: [[dialects-differ-in-record-layout]].
