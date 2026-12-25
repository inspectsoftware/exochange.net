type BackButton = {
  opened(): void;
  closed(): void;
  moved(state: unknown): void;
};

function depthIn(state: unknown): number | undefined {
  if (typeof state !== "object" || state === null || !("depth" in state)) return undefined;
  return typeof state.depth === "number" ? state.depth : undefined;
}

export function backButton(showStart: () => void): BackButton {
  let depth = 0;
  let isOpen = false;
  let isLeaving = false;
  let address = "";

  function addEntry() {
    history.replaceState({ depth: 0 }, "");
    history.pushState({ depth: 1 }, "");
    depth = 1;
    address = location.href;
  }

  return {
    opened() {
      isOpen = true;
      if (depth === 0) addEntry();
    },
    closed() {
      isOpen = false;
      if (depth === 0) return;
      isLeaving = true;
      history.go(-depth);
    },
    moved(state) {
      const reached = depthIn(state);
      const isNewAddress = location.href !== address;
      address = location.href;
      if (reached === undefined) {
        if (!isOpen) return;
        if (isNewAddress) depth += 1;
        history.replaceState({ depth }, "");
        return;
      }
      depth = reached;
      if (isLeaving) {
        isLeaving = false;
        if (isOpen && depth === 0) addEntry();
      } else if (isOpen && depth === 0) {
        isOpen = false;
        showStart();
      }
    },
  };
}
