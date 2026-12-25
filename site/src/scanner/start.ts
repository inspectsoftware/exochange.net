import "../styles/result.css";
import { mount } from "svelte";
import Scanner from "./Scanner.svelte";

const target = document.querySelector("#scanner");
if (target) {
  const shownUntilNow = Array.from(target.childNodes);
  mount(Scanner, { target });
  for (const node of shownUntilNow) node.remove();
}
