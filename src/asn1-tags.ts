/**
 * The display name of an ASN.1 tag (`SEQUENCE`, `[0]`, `[APPLICATION 3]`),
 * shared by decode_asn1 (every node it lists) and encode_asn1 (the root tag
 * of its summary).
 */
import type { Asn1Node } from 'pkinative';

const UNIVERSAL_NAMES: Readonly<Record<number, string>> = {
    0: 'END OF CONTENTS', 1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL', 6: 'OBJECT IDENTIFIER',
    7: 'ObjectDescriptor', 8: 'EXTERNAL', 9: 'REAL', 10: 'ENUMERATED', 11: 'EMBEDDED PDV', 12: 'UTF8String', 13: 'RELATIVE-OID',
    14: 'TIME', 16: 'SEQUENCE', 17: 'SET', 18: 'NumericString', 19: 'PrintableString', 20: 'TeletexString', 21: 'VideotexString',
    22: 'IA5String', 23: 'UTCTime', 24: 'GeneralizedTime', 25: 'GraphicString', 26: 'VisibleString', 27: 'GeneralString',
    28: 'UniversalString', 29: 'CHARACTER STRING', 30: 'BMPString', 31: 'DATE', 32: 'TIME-OF-DAY', 33: 'DATE-TIME', 34: 'DURATION',
};

/** `SEQUENCE`, `[0]`, `[APPLICATION 3]`, `[PRIVATE 0]`, `UNIVERSAL 99`. */
export function tagName(node: Pick<Asn1Node, 'tagClass' | 'tagNumber'>): string {
    switch (node.tagClass) {
        case 'universal': return UNIVERSAL_NAMES[node.tagNumber] ?? `UNIVERSAL ${node.tagNumber}`;
        case 'context': return `[${node.tagNumber}]`;
        default: return `[${node.tagClass.toUpperCase()} ${node.tagNumber}]`;
    }
}
