# Delegation v2: scope patterns and effect class

Status: alpha. Not independently reviewed.

`adae-delegation/2` extends `adae-delegation/1` with three payload fields. A chain must use one version for every hop. Version 1 is unchanged.

## Fields

| Field | Type | Meaning |
|---|---|---|
| `resources` | non-empty string array | Allow patterns |
| `deny_resources` | string array (may be empty) | Deny patterns |
| `max_effect_class` | string | Highest effect class this hop grants |

## Pattern grammar

A pattern is a literal or a literal prefix followed by one trailing `*`. A `*` anywhere else is rejected. `calendar:interview/*` matches every resource that starts with `calendar:interview/`. Containment in this grammar is exact by prefix comparison. A bare `*` is allowed. It is the widest grant the grammar can express and matches every resource. A prefix pattern matches only resources that start with its full prefix. So `calendar:interview/*` does not contain the literal `calendar:interview`.

## Rules at each hop

1. The requested resource matches at least one allow pattern and no deny pattern.
2. The requested effect class is not above `max_effect_class`.
3. Each child allow pattern is contained in one parent allow pattern. Containment across a union of parent patterns is not attempted. This is sound and may reject a valid child.
4. Each parent deny pattern is contained in one child deny pattern. A child may add deny patterns.
5. The child `max_effect_class` is not above the parent value.

## Effect classes

The verifier takes an ordered list. The default is `read` then `write_local` then `write_shared` then `external_send` then `destructive` then `financial`. This order follows the AMEP delegation-continuity materials. Deployments may pass their own order.

## Calling

`verify_delegation_chain` takes `required_effect_class` and an optional `effect_classes`. A v2 chain without `required_effect_class` raises `ValueError`.

## Effect on the AMEP cross-reading

With v2 the four structural attenuation vectors in w3c-cg/agent-identity#8 at `92cdd29` move from diverge to agree. The run gives 17 agree and 4 diverge and 6 with no ADAE input. The remaining divergences concern revocation between claim and commit. This run is by the ADAE author and is not independent.
