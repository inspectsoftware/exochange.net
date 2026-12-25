type Deferred<Value> = {
  promise: Promise<Value>;
  resolve: (value: Value) => void;
  reject: (reason: unknown) => void;
};

export function deferred<Value>(): Deferred<Value> {
  const settlers: Partial<Omit<Deferred<Value>, "promise">> = {};
  const promise = new Promise<Value>((resolve, reject) => {
    settlers.resolve = resolve;
    settlers.reject = reject;
  });
  return {
    promise,
    resolve: (value) => settlers.resolve?.(value),
    reject: (reason) => settlers.reject?.(reason),
  };
}
