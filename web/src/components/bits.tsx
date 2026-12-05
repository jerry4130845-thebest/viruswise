import type { ReactNode } from "react";

/* ------------------------------------------------------------------ */
/* 图标：手写 inline SVG，1.5px 线性，方头，不使用 emoji                */
/* ------------------------------------------------------------------ */

const PATHS: Record<string, ReactNode> = {
  arrow: <path d="M4 12h15M13 6l6 6-6 6" />,
  download: <path d="M12 3v11M7.5 10L12 14.5 16.5 10M4 20h16" />,
  external: (
    <>
      <path d="M14 4h6v6" />
      <path d="M20 4l-9 9" />
      <path d="M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5" />
    </>
  ),
  check: <path d="M4 12.5l5.5 5.5L20 6.5" />,
  dash: <path d="M5 12h14" />,
  file: (
    <>
      <path d="M6 3h7l5 5v13H6z" />
      <path d="M13 3v5h5" />
    </>
  ),
  folder: <path d="M3 6h6l2 2h10v11H3z" />,
  globe: (
    <>
      <circle cx="12" cy="12" r="8.5" />
      <path d="M3.5 12h17M12 3.5c2.5 2.6 2.5 14.4 0 17M12 3.5c-2.5 2.6-2.5 14.4 0 17" />
    </>
  ),
  monitor: (
    <>
      <rect x="3" y="4.5" width="18" height="12" />
      <path d="M9 20.5h6M12 16.5v4" />
    </>
  ),
  extension: (
    <>
      <path d="M9 4.5h6v3a2 2 0 1 0 0 4v3H9v-3a2 2 0 1 1 0-4z" />
      <path d="M9 14.5v5h6v-5" />
    </>
  ),
  alert: (
    <>
      <path d="M12 4l8.5 15.5h-17z" />
      <path d="M12 10v4M12 17.2h.01" />
    </>
  ),
  circle: <circle cx="12" cy="12" r="7" />,
  square: <rect x="5" y="5" width="14" height="14" />,
  book: (
    <>
      <path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v15H6.5A2.5 2.5 0 0 0 4 20.5z" />
      <path d="M4 20.5A2.5 2.5 0 0 1 6.5 18H20v3H6.5A2.5 2.5 0 0 1 4 20.5z" />
    </>
  ),
  chat: <path d="M4 5h16v11H9l-5 4z" />,
  scale: (
    <>
      <path d="M12 3v18M6 7h12" />
      <path d="M6 7l-3 6h6zM18 7l-3 6h6z" />
    </>
  ),
  chevron: <path d="M6 9l6 6 6-6" />,
  link: (
    <>
      <path d="M10 14a4 4 0 0 0 5.7 0l3-3A4 4 0 0 0 13 5.3l-1.7 1.7" />
      <path d="M14 10a4 4 0 0 0-5.7 0l-3 3A4 4 0 0 0 11 18.7l1.7-1.7" />
    </>
  ),
  refresh: (
    <>
      <path d="M20 12a8 8 0 1 1-2.3-5.6" />
      <path d="M20 4v5h-5" />
    </>
  ),
  cpu: (
    <>
      <rect x="6.5" y="6.5" width="11" height="11" />
      <path d="M10 3v3.5M14 3v3.5M10 17.5V21M14 17.5V21M3 10h3.5M3 14h3.5M17.5 10H21M17.5 14H21" />
    </>
  ),
  list: (
    <>
      <path d="M8 6h12M8 12h12M8 18h12" />
      <path d="M4 6h.01M4 12h.01M4 18h.01" />
    </>
  ),
};

export type IconName = keyof typeof PATHS;

export function Icon({
  name,
  className = "h-4 w-4",
}: {
  name: IconName;
  className?: string;
}) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.6}
      strokeLinecap="square"
      strokeLinejoin="miter"
      aria-hidden="true"
      focusable="false"
      className={className}
    >
      {PATHS[name]}
    </svg>
  );
}

/* ------------------------------------------------------------------ */
/* 风险状态：图标 + 文字，绝不只靠颜色表达                             */
/* ------------------------------------------------------------------ */

export type Level = "normal" | "caution" | "stop";

const LEVELS: Record<Level, { text: string; cls: string }> = {
  normal: {
    text: "正常",
    cls: "border-seal/35 bg-seal-tint text-seal",
  },
  caution: {
    text: "留意",
    cls: "border-caution/45 bg-caution-tint text-caution",
  },
  stop: {
    text: "处置",
    cls: "border-stop/40 bg-stop-tint text-stop",
  },
};

export function RiskBadge({ level, className = "" }: { level: Level; className?: string }) {
  const cfg = LEVELS[level];
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 border px-2 py-[4px] font-mono text-[11.5px] leading-none ${cfg.cls} ${className}`}
    >
      {level === "normal" && <Icon name="circle" className="h-3 w-3" />}
      {level === "caution" && <Icon name="alert" className="h-3 w-3" />}
      {level === "stop" && <Icon name="square" className="h-3 w-3" />}
      {cfg.text}
    </span>
  );
}

/* ------------------------------------------------------------------ */
/* 文件标签：全页统一视觉元素                                          */
/* ------------------------------------------------------------------ */

export function FileTag({
  dir,
  name,
  tone = "ink",
  className = "",
}: {
  dir?: string;
  name: string;
  tone?: "ink" | "seal" | "caution";
  className?: string;
}) {
  const dot =
    tone === "seal" ? "bg-seal" : tone === "caution" ? "bg-caution" : "bg-graphite";
  return (
    <span
      className={`inline-flex max-w-full items-center gap-2.5 border border-rule bg-panel px-3 py-2 font-mono text-[13px] leading-none ${className}`}
    >
      <span className={`tag-hole relative h-2.5 w-2.5 shrink-0 rounded-full bg-paper`}>
        <span className={`absolute inset-[3px] rounded-full ${dot}`} />
      </span>
      {dir && <span className="truncate text-mist">{dir}</span>}
      <span className="truncate font-medium text-ink">{name}</span>
    </span>
  );
}

/* ------------------------------------------------------------------ */
/* 章节抬头：装订线 + 栏目号                                           */
/* ------------------------------------------------------------------ */

export function SectionHead({
  num,
  kicker,
  title,
  lead,
  id,
}: {
  num: string;
  kicker: string;
  title: string;
  lead?: string;
  id?: string;
}) {
  return (
    <header id={id} className="scroll-mt-24">
      <div className="flex items-baseline gap-4">
        <span className="font-display text-[13px] font-bold tracking-[0.24em] text-seal">
          {num}
        </span>
        <span className="h-px flex-1 bg-rule" />
        <span className="font-mono text-[11px] tracking-[0.18em] text-mist uppercase">
          {kicker}
        </span>
      </div>
      <h2 className="mt-6 max-w-[20ch] text-[clamp(1.7rem,3.6vw,2.7rem)] leading-[1.2] font-black text-ink">
        {title}
      </h2>
      {lead && (
        <p className="mt-5 max-w-[46rem] text-[15px] leading-[1.9] text-graphite md:text-[16px]">
          {lead}
        </p>
      )}
    </header>
  );
}

/* ------------------------------------------------------------------ */
/* 小字标签                                                            */
/* ------------------------------------------------------------------ */

export function MonoLabel({
  children,
  tone = "mist",
  className = "",
}: {
  children: ReactNode;
  tone?: "mist" | "seal" | "caution" | "ink";
  className?: string;
}) {
  const cls =
    tone === "seal"
      ? "text-seal border-seal/35"
      : tone === "caution"
        ? "text-caution border-caution/45"
        : tone === "ink"
          ? "text-ink border-rule"
          : "text-mist border-rule";
  return (
    <span
      className={`inline-flex items-center gap-1.5 border px-2.5 py-[4px] font-mono text-[11.5px] leading-none tracking-[0.1em] ${cls} ${className}`}
    >
      {children}
    </span>
  );
}

/* ------------------------------------------------------------------ */
/* 按钮                                                                */
/* ------------------------------------------------------------------ */

export function ButtonPrimary({
  href,
  children,
  className = "",
}: {
  href: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={`group inline-flex items-center justify-center gap-2.5 bg-seal px-6 py-4 text-[15px] font-bold text-paper transition-colors duration-200 hover:bg-ink ${className}`}
    >
      {children}
      <Icon
        name="arrow"
        className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-1"
      />
    </a>
  );
}

export function ButtonGhost({
  href,
  children,
  className = "",
}: {
  href: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={`group inline-flex items-center justify-center gap-2.5 border border-ink/25 px-6 py-4 text-[15px] font-medium text-ink transition-colors duration-200 hover:border-ink hover:bg-ink hover:text-paper ${className}`}
    >
      {children}
      <Icon
        name="external"
        className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
      />
    </a>
  );
}

/* ------------------------------------------------------------------ */
/* 链接（下划线滑动）                                                   */
/* ------------------------------------------------------------------ */

export function TextLink({
  href,
  children,
  tone = "seal",
}: {
  href: string;
  children: ReactNode;
  tone?: "seal" | "ink";
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className={`group inline-flex items-center gap-1.5 font-medium underline decoration-rule underline-offset-[5px] transition-colors duration-200 hover:decoration-current ${
        tone === "seal" ? "text-seal" : "text-ink"
      }`}
    >
      {children}
      <Icon
        name="external"
        className="h-3.5 w-3.5 opacity-60 transition-transform duration-200 group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
      />
    </a>
  );
}
