// Reads the small part of Markdown that the lab reports use. The result is data, never HTML, so a report cannot run anything.

export function parseInline(text) {
  const parts = [];
  const pattern = /`([^`]+)`|\*\*([^*]+)\*\*|(?<![\w*])\*([^*\s][^*]*)\*|\[([^\]]+)\]\([^)]*\)/g;
  let end = 0;
  for (const m of text.matchAll(pattern)) {
    if (m.index > end) parts.push({ type: 'text', text: text.slice(end, m.index) });
    parts.push(m[1] ? { type: 'code', text: m[1] } : m[2] ? { type: 'strong', text: m[2] } : m[3] ? { type: 'em', text: m[3] } : { type: 'text', text: m[4] });
    end = m.index + m[0].length;
  }
  if (end < text.length) parts.push({ type: 'text', text: text.slice(end) });
  return parts;
}

const cells = (line) => line.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());

export function parseMarkdown(source) {
  const blocks = [];
  const lines = source.replaceAll('\r\n', '\n').split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const heading = /^(#{1,4}) (.*)/.exec(line);
    if (heading) {
      blocks.push({ type: 'heading', level: heading[1].length, text: heading[2] });
    } else if (line.startsWith('|') && /^\|[\s:|-]+\|$/.test(lines[i + 1] ?? '')) {
      const table = { type: 'table', head: cells(line), right: cells(lines[i + 1]).map((c) => c.endsWith(':')), rows: [] };
      for (i += 2; lines[i]?.startsWith('|'); i += 1) table.rows.push(cells(lines[i]));
      i -= 1;
      blocks.push(table);
    } else if (/^[-*] /.test(line)) {
      const last = blocks.at(-1);
      if (last?.type === 'list' && lines[i - 1] !== '') last.items.push(line.slice(2));
      else blocks.push({ type: 'list', items: [line.slice(2)] });
    } else if (line.trim() && !/^!\[/.test(line)) {
      const last = blocks.at(-1);
      if (last?.type === 'text' && lines[i - 1] !== '') last.text += ` ${line.trim()}`;
      else blocks.push({ type: 'text', text: line.trim() });
    }
  }
  return blocks;
}
