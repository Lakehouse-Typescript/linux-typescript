/** Ports that automatic binding must not hand out, see ip_local_reserved_ports. */
let cachedText = '';
let cached: (port: number) => boolean = () => false;

/** Text such as "8080,9148-9152". */
export function reservedPorts(text: string): (port: number) => boolean {
  if (text === cachedText) return cached;
  const ranges = text.split(',').filter(Boolean).map((r) => {
    const [low, high] = r.split('-').map(Number);
    return [low!, high ?? low!] as const;
  });
  cachedText = text;
  cached = ranges.length === 0 ? () => false : (port) => ranges.some(([low, high]) => port >= low && port <= high);
  return cached;
}
