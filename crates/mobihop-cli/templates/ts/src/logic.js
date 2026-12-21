export function add(a, b) {
  return a + b;
}

export function describeEvent(topic, payload) {
  return `event ${topic} (${payload.length} bytes)`;
}
