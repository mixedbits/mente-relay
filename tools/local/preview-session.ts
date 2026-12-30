// Stop the entire group promptly, even if a simulator never opens its pipe.
export async function servePreviews(
  targets: string[],
  stop: Promise<void>,
  start: () => Promise<void>,
  launch: (target: string, signal: AbortSignal) => Promise<void>,
) {
  const controller = new AbortController();
  const end = stop.finally(() => controller.abort());
  try {
    await Promise.race([start(), end]);
    for (const target of targets) {
      if (controller.signal.aborted) break;
      await Promise.race([launch(target, controller.signal), end]);
    }
    await end;
  } finally {
    controller.abort();
  }
}
