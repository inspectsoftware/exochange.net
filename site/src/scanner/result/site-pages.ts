export const siteHas = (path: string): boolean =>
  document.querySelector(`main > :not(#scanner) a[href="${path}"]`) !== null;
