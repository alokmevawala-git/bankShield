// The server explains invalid input with a list of { loc, msg }. A page can only show text: a list would crash it.
export const readableDetail = (detail) => (Array.isArray(detail)
  ? detail.map((d) => `${d.loc?.at(-1) ?? 'input'}: ${d.msg}`).join('; ')
  : detail);
