import { Landmark } from 'lucide-react';

// The sign of the console, for dark ground: a bank inside a shield.
export function Brand() {
  return (
    <div className="flex items-center gap-3 text-white">
      <span className="relative flex h-9 w-8 shrink-0 items-center justify-center" aria-hidden="true">
        <svg viewBox="0 0 32 36" className="absolute inset-0 h-full w-full"><path d="M16 1 30 6v11c0 9-6 15-14 18C8 32 2 26 2 17V6z" fill="#2f6fd0" /></svg>
        <Landmark className="relative h-4 w-4" />
      </span>
      <span>
        <span className="block text-base font-semibold leading-tight">BankShield</span>
        <span className="block text-xs text-rail-text">Security operations</span>
      </span>
    </div>
  );
}

export function Badge({ tone = 'neutral', children, title }) {
  return <span className={`badge badge-${tone}`} title={title}>{children}</span>;
}

export function PageHead({ title, text, children }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
      <div className="max-w-3xl">
        <h1 className="text-2xl font-semibold tracking-tight text-balance">{title}</h1>
        {text && <p className="mt-1 text-muted">{text}</p>}
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  );
}
