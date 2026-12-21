---
name: alloc-operand-one-based
description: ALLOC's second operand is a ONE-BASED usedFunctions index, 0 meaning the type has no script constructor; read it from TranslateFunction
metadata:
  type: reference
---

`ALLOC`'s second operand is a one-based `usedFunctions` index, with 0 meaning the allocated type has no script constructor. Read straight it resolves to a real function, simply the wrong one, and the callee's owner matches the allocated type in only 322 of 15,619 sites. Subtracting one takes that to 15,619 of 15,619. `asCReader::TranslateFunction` is explicit: for op 0x40 it finds the object type for arg0, and only if arg1 is non-zero calls `FindFunction(arg1 - 1)`.

Note this is per build: the 2010-2012 and 2012-03 engines skip the lookup entirely unless the type is a script object, so for a registered type they leave the field holding whatever the compiler put there, decided per site by whether the module declares that type. The meaning changed again at AngelScript 2.26.1 ([[angelscript-2.25-and-2.26]]), and was read wrong once before the binary settled it.

**Why:** a field that is off by one looks exactly like a field that means something else, and only the binary says which ([[a-metric-can-be-confidently-wrong]]).

**How to apply:** resolve ALLOC's constructor by `FindFunction(arg1 - 1)` under a non-zero guard, and judge it by the owner matching the allocated type. Related: [[operand-naming-by-saturation]], [[a-resolver-returning-a-placeholder-isnt-resolving]].
