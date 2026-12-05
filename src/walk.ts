/**
 * The one bounded walk over a raw tool input, shared by the cache gate
 * (`isPathInput`, `hasVolatileValue`) and the cache's own secret probe
 * (`holdsSecret`), so every gate looks exactly as deep as the others.
 */

/** How deep a gate walks a raw input (the root is depth 0). */
export const WALK_DEPTH = 8;

/**
 * True when `test` holds for the value or for any object or array nested in
 * it, down to {@link WALK_DEPTH}. Primitives are never tested; an array is
 * tested as a node, then walked element by element.
 */
export function someNode(value: unknown, test: (node: object) => boolean, depth = 0): boolean {
    if (depth > WALK_DEPTH || value === null || typeof value !== 'object') return false;
    if (test(value)) return true;
    const children: readonly unknown[] = Array.isArray(value) ? value : Object.values(value);
    return children.some((child) => someNode(child, test, depth + 1));
}

/**
 * True when the value nests objects or arrays deeper than {@link WALK_DEPTH}:
 * a gate that cannot see the bottom of an input must not call it clean, so the
 * cache refuses such a call (fail closed). Bounded: it stops one level past the bound.
 */
export function exceedsWalkDepth(value: unknown, depth = 0): boolean {
    if (value === null || typeof value !== 'object') return false;
    if (depth > WALK_DEPTH) return true;
    const children: readonly unknown[] = Array.isArray(value) ? value : Object.values(value);
    return children.some((child) => exceedsWalkDepth(child, depth + 1));
}
