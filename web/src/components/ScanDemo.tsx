import { useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { FileTag, Icon, MonoLabel } from "./bits";

type Mode = "local" | "cloud";

const TABS: { id: Mode; label: string; latin: string }[] = [
  { id: "local", label: "本地扫描", latin: "LOCAL / CLAMAV" },
  { id: "cloud", label: "云端查询", latin: "CLOUD / VIRUSTOTAL" },
];

type Step = {
  idx: string;
  title: string;
  meta: string;
  note: string;
  io: string;
  ioTone: "seal" | "caution";
  branch?: boolean;
};

const FLOWS: Record<
  Mode,
  { steps: Step[]; callout: string; calloutTone: "seal" | "caution" }
> = {
  local: {
    steps: [
      {
        idx: "01",
        title: "本机 ClamAV 病毒库",
        meta: "引擎 + 病毒库就绪",
        note: "扫描只在这台电脑上进行，文件不离开本机。",
        io: "不发送文件",
        ioTone: "seal",
      },
      {
        idx: "02",
        title: "扫描结果",
        meta: "在本机得出结论",
        note: "命中或未命中，都由本机引擎给出，全程可离线。",
        io: "不发送文件",
        ioTone: "seal",
      },
    ],
    callout: "引擎和病毒库就绪后，断网也能扫描。",
    calloutTone: "seal",
  },
  cloud: {
    steps: [
      {
        idx: "01",
        title: "文件指纹 SHA-256",
        meta: "先计算摘要，不等于已上传",
        note: "同一份文件会得到固定的指纹，云端靠它认出文件。",
        io: "发送 SHA-256 指纹",
        ioTone: "caution",
      },
      {
        idx: "02",
        title: "VirusTotal",
        meta: "联网查询已有报告",
        note: "把指纹交给云端，比对社区已经分析过的结果。",
        io: "发送 SHA-256 指纹",
        ioTone: "caution",
      },
      {
        idx: "03",
        title: "已有报告",
        meta: "云端认得这个指纹",
        note: "直接读取现成结论，不需要再把文件交出去。",
        io: "按你的选择",
        ioTone: "caution",
      },
      {
        idx: "—",
        title: "没有报告",
        meta: "云端查不到这个指纹",
        note: "流程停在这里，下一步由你决定，程序不会自行上传。",
        io: "是否上传文件，由你决定。",
        ioTone: "caution",
        branch: true,
      },
    ],
    callout: "查询之前，文件内容都没有被发送；上传与否始终需要你确认。",
    calloutTone: "caution",
  },
};

export default function ScanDemo() {
  const [mode, setMode] = useState<Mode>("local");
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft" && e.key !== "Home" && e.key !== "End")
      return;
    e.preventDefault();
    let next = i;
    if (e.key === "ArrowRight") next = (i + 1) % TABS.length;
    if (e.key === "ArrowLeft") next = (i - 1 + TABS.length) % TABS.length;
    if (e.key === "Home") next = 0;
    if (e.key === "End") next = TABS.length - 1;
    setMode(TABS[next].id);
    tabRefs.current[next]?.focus();
  };

  const flow = FLOWS[mode];

  return (
    <div className="border border-rule bg-panel shadow-[0_1px_0_0_rgba(27,29,28,0.04),0_18px_40px_-32px_rgba(27,29,28,0.45)]">
      {/* 面板抬头 */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule px-4 py-3 md:px-5">
        <div className="flex items-center gap-2.5">
          <MonoLabel tone="ink">流程示意</MonoLabel>
          <span className="font-mono text-[11px] text-mist">FLOW SCHEMATIC</span>
        </div>
        <span className="font-mono text-[11px] text-mist">示例 · 不读取你的文件</span>
      </div>

      {/* 文件标签：两种方式下完全不动 */}
      <div className="border-b border-rule bg-paper/70 px-4 py-4 md:px-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <FileTag dir="Downloads /" name="setup.exe" />
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-seal">
            <Icon name="check" className="h-3.5 w-3.5" />
            两种方式下都不变
          </span>
        </div>
      </div>

      {/* 切换 */}
      <div
        role="tablist"
        aria-label="选择检查方式"
        className="grid grid-cols-2 border-b border-rule"
      >
        {TABS.map((t, i) => {
          const active = mode === t.id;
          return (
            <button
              key={t.id}
              ref={(el) => {
                tabRefs.current[i] = el;
              }}
              role="tab"
              id={`tab-${t.id}`}
              aria-selected={active}
              tabIndex={active ? 0 : -1}
              onClick={() => setMode(t.id)}
              onKeyDown={(e) => onKeyDown(e, i)}
              className={`relative flex flex-col items-start gap-1 px-4 py-3.5 text-left transition-colors duration-200 md:px-5 ${
                i === 0 ? "border-r border-rule" : ""
              } ${
                active
                  ? "bg-seal-tint/70 text-ink"
                  : "bg-panel text-graphite hover:bg-paper hover:text-ink"
              }`}
            >
              <span className="flex items-center gap-2 text-[15px] font-bold">
                <span
                  aria-hidden
                  className={`inline-block h-2.5 w-2.5 border ${
                    active ? "border-seal bg-seal" : "border-mist bg-transparent"
                  }`}
                />
                {t.label}
              </span>
              <span className="font-mono text-[10px] tracking-[0.14em] text-mist">
                {t.latin}
              </span>
              {active && (
                <span
                  aria-hidden
                  className="absolute inset-x-0 bottom-0 h-[3px] bg-seal"
                />
              )}
            </button>
          );
        })}
      </div>

      {/* 流程体 */}
      <div
        role="tabpanel"
        id={`panel-${mode}`}
        aria-labelledby={`tab-${mode}`}
        tabIndex={0}
        className="px-4 py-5 md:px-5"
      >
        <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1.5 font-mono text-[11px] text-mist">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-3 w-[3px] bg-caution" />
            琥珀标记 = 随检查方式改变的步骤
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-3 w-[3px] bg-seal" />
            青色 = 不发送文件
          </span>
        </div>

        <ol key={mode} className="relative">
          {flow.steps.map((s, i) => {
            const nextIsBranch = !!flow.steps[i + 1]?.branch;
            return (
            <li
              key={s.idx + s.title}
              className="rise-in relative pb-6 last:pb-0"
              style={{ animationDelay: `${i * 80}ms` }}
            >
              {/* 连接细线 */}
              {i < flow.steps.length - 1 && (
                <span
                  aria-hidden
                  className={`absolute top-9 bottom-0 left-[17px] w-px ${
                    nextIsBranch
                      ? "border-l border-dashed border-caution/70 bg-transparent"
                      : "bg-rule"
                  }`}
                />
              )}

              {/* 步骤号 */}
              <span
                aria-hidden
                className={`absolute top-0 left-0 flex h-9 w-9 items-center justify-center border font-mono text-[11px] ${
                  s.branch
                    ? "border-caution/60 bg-caution-tint text-caution"
                    : "border-rule bg-paper text-graphite"
                }`}
              >
                {s.idx}
              </span>

              {/* 琥珀差异标记 */}
              <span
                aria-hidden
                className={`absolute top-0 left-[38px] h-9 w-[3px] ${
                  s.branch ? "bg-caution" : "bg-caution/70"
                }`}
              />

              <div className="pl-[52px]">
                <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                  <h4 className="text-[15.5px] leading-tight font-bold text-ink">
                    {s.title}
                  </h4>
                  {s.branch && (
                    <span className="border border-caution/50 px-1.5 py-[2px] font-mono text-[10px] tracking-[0.14em] text-caution">
                      分支
                    </span>
                  )}
                  <span className="font-mono text-[11.5px] text-mist">{s.meta}</span>
                </div>

                <p className="mt-1.5 max-w-[46ch] text-[13.5px] leading-[1.75] text-graphite">
                  {s.note}
                </p>

                <div
                  className={`mt-2.5 inline-flex items-center gap-2 border px-2.5 py-1.5 font-mono text-[11.5px] ${
                    s.ioTone === "seal"
                      ? "border-seal/35 bg-seal-tint text-seal"
                      : "border-caution/45 bg-caution-tint text-caution"
                  }`}
                >
                  <span aria-hidden>◆</span>
                  {s.io}
                </div>
              </div>
            </li>
            );
          })}
        </ol>

        {/* 结论句 */}
        <div
          className={`mt-5 flex items-start gap-3 border-l-[3px] px-4 py-3.5 text-[14px] leading-[1.8] ${
            flow.calloutTone === "seal"
              ? "border-seal bg-seal-tint/60 text-seal"
              : "border-caution bg-caution-tint/70 text-caution"
          }`}
        >
          <Icon
            name={flow.calloutTone === "seal" ? "circle" : "alert"}
            className="mt-1 h-4 w-4 shrink-0"
          />
          <span className="font-medium">{flow.callout}</span>
        </div>
      </div>

      {/* 免责说明 */}
      <div className="border-t border-rule bg-paper/70 px-4 py-4 md:px-5">
        <p className="font-mono text-[11px] tracking-[0.12em] text-graphite uppercase">
          This is a diagram
        </p>
        <ul className="mt-2 space-y-1.5 text-[13px] leading-[1.7] text-graphite">
          <li className="flex gap-2.5">
            <span aria-hidden className="mt-[7px] h-px w-3 shrink-0 bg-rule" />
            不读取访客文件，本页不会打开你电脑上的任何内容。
          </li>
          <li className="flex gap-2.5">
            <span aria-hidden className="mt-[7px] h-px w-3 shrink-0 bg-rule" />
            不调用扫描 API，页面上没有任何检测请求。
          </li>
          <li className="flex gap-2.5">
            <span aria-hidden className="mt-[7px] h-px w-3 shrink-0 bg-rule" />
            不伪装成正在检测访客电脑，图中文件名是固定示例。
          </li>
        </ul>
      </div>
    </div>
  );
}
