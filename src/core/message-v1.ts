/** Existing v=1 wire format. Field order is part of the signed bytes. */
export function canonicalMessageV1(input: {
    from: string;
    message: string;
    timestamp: string;
}): string {
    return JSON.stringify({ v: 1, from: input.from, message: input.message, timestamp: input.timestamp });
}
