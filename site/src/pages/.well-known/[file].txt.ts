import type { APIRoute, GetStaticPaths } from "astro";
import { CONTACT } from "../../knowledge/contact.ts";
import { securityTxt } from "../../knowledge/security-txt.ts";

export const getStaticPaths = (() =>
  CONTACT === null
    ? []
    : [
        {
          params: { file: "security" },
          props: { text: securityTxt(CONTACT, new Date()) },
        },
      ]) satisfies GetStaticPaths;

export const GET: APIRoute<{ text: string }> = ({ props }) => new Response(props.text);
