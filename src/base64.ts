/**
 * Shared base64 decoding with agent-friendly diagnostics.
 *
 * `Buffer.from(x, 'base64')` never throws — it silently skips invalid
 * characters — so the classic mistakes an LLM makes (a `data:…;base64,`
 * URI, PEM text pasted as base64, base64 encoded twice) would surface much
 * later as opaque engine errors. These helpers catch them at the boundary
 * with a remedy in the message.
 */
import { ToolError } from './errors.js';

const DATA_URI_RE = /^data:[^,]*;base64,/i;

/** Decode base64 (tolerating whitespace and a `data:…;base64,` prefix). */
export function decodeBase64Field(value: string, field: string): Uint8Array {
    const stripped = value.replace(DATA_URI_RE, '').replace(/\s+/g, '');
    if (stripped.length === 0 || /[^A-Za-z0-9+/=_-]/.test(stripped)) {
        throw new ToolError('VALIDATION_ERROR', `${field} is not valid base64 (a plain base64 string is expected — no PEM armour; a leading data:…;base64, prefix is tolerated and stripped).`, { field });
    }
    return new Uint8Array(Buffer.from(stripped, 'base64'));
}

/**
 * Decode a base64 DER object. Only the unmistakable agent mistakes are
 * intercepted here (empty payload, PEM text, nested `data:` URI, base64
 * encoded twice); everything else is handed to the engine, whose parser is
 * the authority on what the bytes are.
 */
export function decodeDerBase64(value: string, field = 'derBase64'): Uint8Array {
    if (/-----BEGIN /.test(value)) {
        throw new ToolError('VALIDATION_ERROR', `${field} holds PEM text — pass it in the \`pem\` member instead (derBase64 is the raw DER as base64).`, { field, remedy: 'pem' });
    }
    const bytes = decodeBase64Field(value, field);
    if (bytes.length === 0) {
        throw new ToolError('VALIDATION_ERROR', `${field} decodes to an empty buffer.`, { field });
    }
    const head = Buffer.from(bytes.subarray(0, 12)).toString('latin1');
    const hint = head.startsWith('-----BEGIN')
        ? 'the value is PEM text — pass it in the `pem` member instead'
        : head.startsWith('data:')
            ? 'the value is a nested data: URI'
            : /^MI[A-Za-z0-9+/]/.test(head)
                ? 'the value is base64 encoded twice'
                : undefined;
    if (hint !== undefined) {
        throw new ToolError('VALIDATION_ERROR', `${field} does not decode to a DER object: ${hint}. Pass the raw DER bytes as base64 (exactly once).`, { field, remedy: head.startsWith('-----BEGIN') ? 'pem' : undefined });
    }
    return bytes;
}

/** Encode bytes as standard base64 (no line breaks). */
export function encodeBase64(bytes: Uint8Array): string {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
}
