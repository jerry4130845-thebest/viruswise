import { FileTag, Icon, RiskBadge } from "./bits";

const STAGES = [
  {
    num: "01",
    title: "观察新进程",
    desc: "记录进程名、来源路径、父进程和启动时间，只做记录，不先下结论。",
    items: ["进程名与来源路径", "父进程与启动时间"],
  },
  {
    num: "02",
    title: "结合白名单和行为评分判断",
    desc: "已在白名单里的直接放行；不在白名单的，按行为线索累积分值。",
    items: ["白名单命中 → 放行", "未命中 → 按行为评分排序"],
  },
  {
    num: "03",
    title: "按风险记录、提醒或处置",
    desc: "低风险只写入日志，中风险弹出提醒，高风险才考虑阻断，处置权仍在你手上。",
    items: ["记录 / 提醒 / 处置", "每条结论都可回看"],
  },
];

export default function DefenseTimeline() {
  return (
    <div className="border border-rule bg-panel">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule px-4 py-3 md:px-6">
        <span className="font-mono text-[11px] tracking-[0.16em] text-graphite uppercase">
          Process timeline · 进程时间线
        </span>
        <span className="font-mono text-[11px] text-mist">主动防御 · 程序运行之后</span>
      </div>

      {/* 三个阶段 */}
      <ol className="relative px-4 py-6 md:px-6 md:py-8">
        <span
          aria-hidden
          className="draw-x absolute top-[38px] right-6 left-6 hidden h-px bg-rule md:block"
        />
        <div className="grid gap-7 md:grid-cols-3 md:gap-6">
          {STAGES.map((s, i) => (
            <li key={s.num} className="relative">
              <div className="flex items-center gap-3">
                <span className="flex h-8 w-8 shrink-0 items-center justify-center border border-seal bg-seal font-mono text-[11px] font-medium text-paper">
                  {s.num}
                </span>
                {i < STAGES.length - 1 && (
                  <span
                    aria-hidden
                    className="hidden h-px flex-1 bg-rule md:block"
                  />
                )}
              </div>
              <h4 className="mt-3.5 text-[15.5px] leading-snug font-bold text-ink">
                {s.title}
              </h4>
              <p className="mt-2 text-[13.5px] leading-[1.8] text-graphite">{s.desc}</p>
              <ul className="mt-3 space-y-1.5">
                {s.items.map((it) => (
                  <li
                    key={it}
                    className="flex items-start gap-2 font-mono text-[11.5px] text-mist"
                  >
                    <Icon name="dash" className="mt-[3px] h-3 w-3 shrink-0" />
                    {it}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </div>
      </ol>

      {/* 示例事件 */}
      <div className="border-t border-rule bg-paper/70 px-4 py-6 md:px-6">
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-mono text-[11px] tracking-[0.16em] text-caution uppercase">
            示例 · Example event
          </span>
          <span className="h-px flex-1 bg-rule" />
        </div>

        <div className="mt-4 border border-caution/45 bg-caution-tint/60">
          {/* 事件行 */}
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-caution/35 px-4 py-3">
            <span className="font-mono text-[12px] text-graphite">14:02:11</span>
            <RiskBadge level="caution" />
            <span className="min-w-0 flex-1 font-mono text-[12.5px] break-all text-ink">
              Downloads / setup.exe → powershell.exe
            </span>
          </div>

          {/* 注释引线 */}
          <div className="relative px-4 py-4 pl-10 md:pl-12">
            <span
              aria-hidden
              className="absolute top-4 bottom-4 left-[18px] w-px bg-caution/50 md:left-[26px]"
            />
            <span
              aria-hidden
              className="absolute top-[22px] left-[18px] h-px w-3 bg-caution/50 md:left-[26px] md:w-5"
            />
            <p className="font-mono text-[11px] tracking-[0.14em] text-caution uppercase">
              为什么这个进程值得留意
            </p>
            <p className="mt-2 max-w-[62ch] text-[14px] leading-[1.85] text-ink">
              它是从下载目录启动的，并且尝试写入开机启动项。这两条都是
              <strong className="font-bold">行为线索</strong>
              ，不是病毒判定——很多正常软件也会这么做。VirusWise 只把它标成「留意」并提醒你，
              是否继续、是否处置，由你决定。
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <FileTag dir="" name="setup.exe" tone="caution" />
              <span className="font-mono text-[11.5px] text-graphite">
                依据：来源路径 + 启动项写入
              </span>
            </div>
          </div>
        </div>

        {/* 风险图例：图标 + 文字 */}
        <div className="mt-5 grid gap-3 sm:grid-cols-3">
          {[
            {
              level: "normal" as const,
              text: "记录到日志，不打扰你",
            },
            {
              level: "caution" as const,
              text: "弹出提醒，等你判断",
            },
            {
              level: "stop" as const,
              text: "阻断该动作并保留证据",
            },
          ].map((r) => (
            <div
              key={r.level}
              className="flex items-start gap-2.5 border border-rule bg-panel px-3 py-3"
            >
              <RiskBadge level={r.level} />
              <span className="text-[13px] leading-[1.7] text-graphite">{r.text}</span>
            </div>
          ))}
        </div>

        <p className="mt-4 border-l-[3px] border-seal bg-seal-tint/55 px-4 py-3 text-[14px] leading-[1.8] text-seal">
          陌生程序不等于病毒。主动防御给出的是行为评分和提醒，把最终判断留给你。
        </p>
      </div>
    </div>
  );
}
