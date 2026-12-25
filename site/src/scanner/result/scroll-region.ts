import type { Attachment } from "svelte/attachments";

export const focusableWhenItScrolls: Attachment<HTMLElement> = (region) => {
  const observer = new ResizeObserver(() => {
    const scrolls =
      region.scrollWidth > region.clientWidth || region.scrollHeight > region.clientHeight;
    if (scrolls) region.tabIndex = 0;
    else region.removeAttribute("tabindex");
  });
  observer.observe(region);
  for (const child of region.children) observer.observe(child);
  return () => observer.disconnect();
};
