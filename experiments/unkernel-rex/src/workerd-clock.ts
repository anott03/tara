// unkernel's short poll_oneoff waits race a host timer against Atomics.waitAsync.
// In workerd a waitAsync continuation can run outside any request, where
// clearing the timer throws and leaves the guest permanently parked. Keep the
// host timer as the fallback, as Computerplease does for its unkernel guests.
const nativeWait = Atomics.waitAsync;
const probe = new Uint8Array(1);
if (nativeWait) {
  Atomics.waitAsync = ((...args: Parameters<typeof nativeWait>) => {
    const result = nativeWait.apply(Atomics, args);
    if (result.async) {
      result.value = result.value.then((value) => {
        try {
          crypto.getRandomValues(probe);
          return value;
        } catch {
          return new Promise<never>(() => {});
        }
      });
    }
    return result;
  }) as typeof nativeWait;
}
