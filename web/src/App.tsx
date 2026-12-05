import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import ScanDemo from "./components/ScanDemo";
import DefenseTimeline from "./components/DefenseTimeline";
import {
  ButtonGhost,
  ButtonPrimary,
  Icon,
  MonoLabel,
  SectionHead,
  TextLink,
} from "./components/bits";

const REPO = "https://github.com/jerry4130845-thebest/viruswise";
const RELEASES = `${REPO}/releases`;
const DOCS = `${REPO}/blob/main/README.zh-CN.md`;
const ISSUES = `${REPO}/issues`;
const LICENSE = `${REPO}/blob/main/LICENSE`;
const EXT_RELEASE = `${RELEASES}/extension`;

/* ------------------------------------------------------------------ */

type Release = { tag: string; date: string; asset: string; size: number };
type ReleaseState = "loading" | "ok" | "fail";

function useRelease() {
  const [state, setState] = useState<ReleaseState>("loading");
  const [rel, setRel] = useState<Release | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    fetch(
      "https://api.github.com/repos/jerry4130845-thebest/viruswise/releases/latest",
      { signal: ctrl.signal, headers: { Accept: "application/vnd.github+json" } },
    )
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error("bad status"))))
      .then((d: any) => {
        const asset = Array.isArray(d?.assets) ? d.assets[0] : null;
        setRel({
          tag: String(d?.tag_name ?? ""),
          date: String(d?.published_at ?? "").slice(0, 10),
          asset: String(asset?.name ?? ""),
          size: Number(asset?.size ?? 0),
        });
        setState("ok");
      })
      .catch((e: any) => {
        if (e?.name !== "AbortError") setState("fail");
      });
    return () => ctrl.abort();
  }, []);

  return { state, rel };
}

const mb = (n: number) => `${(n / 1048576).toFixed(1)} MB`;

/* ------------------------------------------------------------------ */

function Logo({ className = "h-7 w-7" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 28 28"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.8}
      strokeLinejoin="miter"
      aria-hidden="true"
      className={className}
    >
      <path d="M4 6.5A2.5 2.5 0 0 1 6.5 4h9.4a2.5 2.5 0 0 1 1.77.73l6.6 6.6A2.5 2.5 0 0 1 25 13.1v8.4A2.5 2.5 0 0 1 22.5 24h-16A2.5 2.5 0 0 1 4 21.5z" />
      <circle cx="19.6" cy="8.4" r="2.3" />
      <path d="M8.5 17.4l3 3 6-6.4" strokeWidth={2} />
    </svg>
  );
}

function Band({
  id,
  children,
  className = "",
}: {
  id?: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section id={id} className="mx-auto max-w-[1440px] px-5 lg:px-12">
      <div
        className={`relative border-l border-rule pl-5 md:pl-8 lg:pl-10 ${className}`}
      >
        <span
          aria-hidden
          className="absolute top-[62px] -left-[3.5px] h-1.5 w-1.5 bg-seal md:top-[86px]"
        />
        {children}
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */

function Header() {
  const nav = [
    { href: "#scope", label: "检查范围" },
    { href: "#defense", label: "主动防御" },
    { href: "#web", label: "网页防护" },
    { href: "#faq", label: "常见问题" },
  ];
  return (
    <header className="sticky top-0 z-40 border-b border-rule bg-paper/90 backdrop-blur-[6px]">
      <div className="mx-auto flex max-w-[1440px] items-center gap-4 px-5 py-3 lg:px-12">
        <a href="#top" className="flex shrink-0 items-center gap-2.5 text-seal">
          <Logo />
          <span className="text-[15.5px] leading-none font-black tracking-tight text-ink">
            VirusWise
          </span>
        </a>
        <span className="hidden font-mono text-[10.5px] tracking-[0.14em] text-mist sm:inline">
          开源 · GPL-3.0
        </span>

        <nav className="ml-auto flex items-center gap-1">
          {nav.map((n) => (
            <a
              key={n.href}
              href={n.href}
              className="hidden px-3 py-2 text-[13.5px] font-medium text-graphite transition-colors hover:text-ink md:inline-block"
            >
              {n.label}
            </a>
          ))}
          <a
            href={RELEASES}
            target="_blank"
            rel="noopener noreferrer"
            className="ml-1 inline-flex items-center gap-2 bg-seal px-4 py-2.5 text-[13.5px] font-bold text-paper transition-colors hover:bg-ink sm:px-5"
          >
            获取 Windows 版
            <Icon name="download" className="h-3.5 w-3.5" />
          </a>
        </nav>
      </div>
    </header>
  );
}

/* ------------------------------------------------------------------ */

function Hero({ state, rel }: { state: ReleaseState; rel: Release | null }) {
  const facts = [
    {
      k: "检查什么",
      v: "单个文件、文件夹、自定义路径，以及本地固定磁盘上的整块硬盘。",
    },
    {
      k: "会不会上传",
      v: "本地扫描不上传，文件留在本机；云端查询先比对指纹，是否上传文件由你决定。",
    },
    {
      k: "去哪里下载",
      v: "GitHub Releases。页面显示的版本号、发布日期与安装包名都读自发布页。",
    },
  ];

  return (
    <section id="top" className="relative overflow-hidden border-b border-rule">
      <img
        src="images/workbench.jpg"
        alt=""
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 h-full w-full object-cover object-right opacity-[0.16] mix-blend-multiply"
      />
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 bg-gradient-to-r from-paper via-paper/94 to-paper/45 lg:to-transparent"
      />

      <div className="relative mx-auto max-w-[1440px] px-5 lg:px-12">
        <div className="relative border-l border-rule pl-5 md:pl-8 lg:pl-10">
          <span
            aria-hidden
            className="absolute top-[45px] -left-[3.5px] h-1.5 w-1.5 bg-seal lg:top-[69px]"
          />

          <div className="grid gap-10 pt-10 pb-14 lg:grid-cols-12 lg:gap-x-12 lg:gap-y-7 lg:pt-16 lg:pb-20">
            {/* 左上：文案 */}
            <div className="lg:col-span-6 lg:col-start-1 lg:row-start-1">
              <p className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11.5px] tracking-[0.16em] text-graphite uppercase">
                <span className="text-seal">VirusWise</span>
                <span aria-hidden className="h-px w-6 bg-rule" />
                <span>Windows 开源安全工具</span>
              </p>

              <h1 className="mt-6 text-[clamp(2.15rem,5.6vw,4.15rem)] leading-[1.1] font-black tracking-[-0.03em] text-ink">
                刚下载的文件，
                <br />
                先别急着打开。
              </h1>

              <p className="mt-6 max-w-[34rem] text-[clamp(15px,1.5vw,17px)] leading-[1.95] text-graphite">
                用 ClamAV 在电脑上扫描文件，或用 VirusTotal 查询已有报告。程序运行之后，还可以用主动防御留意可疑行为。
              </p>

              <div className="mt-8 flex flex-wrap gap-3">
                <ButtonPrimary href={RELEASES}>获取 Windows 版</ButtonPrimary>
                <ButtonGhost href={REPO}>查看源代码</ButtonGhost>
              </div>

              <p className="mt-4 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[12px] text-graphite">
                {state === "loading" && (
                  <span className="slow-blink">正在读取发布信息…</span>
                )}
                {state === "ok" && rel && (
                  <>
                    <span className="text-seal">当前发布版本 {rel.tag}</span>
                    <span aria-hidden className="text-mist">·</span>
                    <span>{rel.date}</span>
                    <span aria-hidden className="text-mist">·</span>
                    <a
                      href={RELEASES}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="underline decoration-rule underline-offset-4 hover:decoration-seal"
                    >
                      查看发布版本
                    </a>
                  </>
                )}
                {state === "fail" && (
                  <a
                    href={RELEASES}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-seal underline decoration-rule underline-offset-4 hover:decoration-seal"
                  >
                    查看发布版本 →
                  </a>
                )}
              </p>
            </div>

            {/* 右：演示，向右出血（手机端排在标题与下载按钮之后） */}
            <div className="lg:col-span-6 lg:col-start-7 lg:row-span-2 lg:row-start-1 lg:-mr-12">
              <ScanDemo />
            </div>

            {/* 首屏三问（手机端排在演示之后） */}
            <div className="lg:col-span-6 lg:col-start-1 lg:row-start-2">
              <dl className="border-t border-rule">
                {facts.map((f) => (
                  <div
                    key={f.k}
                    className="flex flex-col gap-1 border-b border-rule py-3.5 sm:flex-row sm:gap-6"
                  >
                    <dt className="w-[7.5rem] shrink-0 font-mono text-[11.5px] tracking-[0.1em] text-mist">
                      {f.k}
                    </dt>
                    <dd className="max-w-[42ch] text-[14px] leading-[1.75] text-ink">
                      {f.v}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */

type Mark =
  | { kind: "support" }
  | { kind: "none" }
  | { kind: "tag"; text: string; tone: "seal" | "caution" };

type Cell = { text: string; mark: Mark };
type Row = { row: string; flag?: boolean; local: Cell; cloud: Cell };

function MarkView({ mark }: { mark: Mark }) {
  if (mark.kind === "tag") {
    const cls =
      mark.tone === "seal"
        ? "border-seal/40 bg-seal-tint text-seal"
        : "border-caution/50 bg-caution-tint text-caution";
    return (
      <span
        className={`inline-flex shrink-0 items-center gap-1.5 border px-2 py-[4px] font-mono text-[11.5px] leading-none ${cls}`}
      >
        <span aria-hidden>{mark.tone === "seal" ? "●" : "▲"}</span>
        {mark.text}
      </span>
    );
  }
  const ok = mark.kind === "support";
  return (
    <span
      className={`inline-flex items-center gap-1.5 text-[13.5px] ${
        ok ? "text-seal" : "text-mist"
      }`}
    >
      <Icon name={ok ? "check" : "dash"} className="h-4 w-4 shrink-0" />
      {ok ? "支持" : "不支持"}
    </span>
  );
}

const TABLE: Row[] = [
  {
    row: "单个文件",
    local: { text: "", mark: { kind: "support" } },
    cloud: { text: "", mark: { kind: "support" } },
  },
  {
    row: "文件夹",
    local: { text: "递归子目录", mark: { kind: "support" } },
    cloud: { text: "递归子目录", mark: { kind: "support" } },
  },
  {
    row: "自定义目标（指定路径）",
    local: { text: "任意指定路径", mark: { kind: "support" } },
    cloud: { text: "只能选文件或文件夹", mark: { kind: "none" } },
  },
  {
    row: "本地固定磁盘全盘扫描",
    local: { text: "整块本地磁盘", mark: { kind: "support" } },
    cloud: { text: "不提供全盘方式", mark: { kind: "none" } },
  },
  {
    row: "是否需要联网",
    flag: true,
    local: {
      text: "断网也能扫描",
      mark: { kind: "tag", text: "离线", tone: "seal" },
    },
    cloud: {
      text: "查询必须联网",
      mark: { kind: "tag", text: "联网", tone: "caution" },
    },
  },
  {
    row: "会发送什么",
    flag: true,
    local: {
      text: "什么都不发送，扫描在本机完成",
      mark: { kind: "tag", text: "不发送", tone: "seal" },
    },
    cloud: {
      text: "先发送 SHA-256 指纹查询已有报告；是否上传文件内容由你决定，并需配置 API Key",
      mark: { kind: "tag", text: "按你选择", tone: "caution" },
    },
  },
];

function ScopeTable() {
  return (
    <div className="mt-9">
      <div className="-mx-5 overflow-x-auto px-5 lg:mx-0 lg:px-0">
        <table className="w-full min-w-[680px] border-collapse text-left">
          <caption className="sr-only">ClamAV 本地扫描与 VirusTotal 云端查询的对照</caption>
          <thead>
            <tr className="border-y border-ink/85">
              <th
                scope="col"
                className="w-[13.5rem] bg-paper py-3 pr-4 align-bottom font-mono text-[11px] font-normal tracking-[0.14em] text-graphite uppercase"
              >
                检查对象
              </th>
              <th
                scope="col"
                className="bg-paper py-3 pr-4 align-bottom"
              >
                <span className="block text-[14.5px] font-bold text-ink">本地 ClamAV</span>
                <span className="font-mono text-[10.5px] tracking-[0.12em] text-mist">
                  OFFLINE
                </span>
              </th>
              <th
                scope="col"
                className="bg-paper py-3 align-bottom"
              >
                <span className="block text-[14.5px] font-bold text-ink">
                  云端 VirusTotal
                </span>
                <span className="font-mono text-[10.5px] tracking-[0.12em] text-mist">
                  ONLINE
                </span>
              </th>
            </tr>
          </thead>
          <tbody>
            {TABLE.map((r) => (
              <tr
                key={r.row}
                className={`border-b border-rule align-top ${
                  r.flag ? "bg-caution-tint/45" : ""
                }`}
              >
                <th
                  scope="row"
                  className={`sticky left-0 z-10 py-4 pr-4 text-left text-[14px] leading-[1.65] font-medium text-ink ${
                    r.flag ? "bg-[#f6ecdc]" : "bg-paper"
                  }`}
                >
                  {r.flag && (
                    <span
                      aria-hidden
                      className="mr-2 inline-block h-2 w-2 translate-y-[-1px] bg-caution"
                    />
                  )}
                  {r.row}
                </th>
                <td className="py-4 pr-4">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                    <MarkView mark={r.local.mark} />
                    {r.local.text && (
                      <span
                        className={`text-[13.5px] leading-[1.7] ${
                          r.flag ? "text-ink" : "text-graphite"
                        }`}
                      >
                        {r.local.text}
                      </span>
                    )}
                  </div>
                </td>
                <td className="py-4">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                    <MarkView mark={r.cloud.mark} />
                    {r.cloud.text && (
                      <span
                        className={`max-w-[36ch] text-[13.5px] leading-[1.7] ${
                          r.flag ? "text-ink" : "text-graphite"
                        }`}
                      >
                        {r.cloud.text}
                      </span>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-5 flex flex-wrap items-start gap-3">
        <MonoLabel tone="caution">联网与发送</MonoLabel>
        <p className="max-w-[62ch] text-[14px] leading-[1.85] text-graphite">
          琥珀色两行是很多人最关心的部分，所以放在表格里，不放在页脚。云端查询需要联网，并在设置中配置你自己的
          API Key；本地扫描不依赖网络。
        </p>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */

function ExtensionSection() {
  const comps = [
    {
      icon: "monitor" as const,
      name: "Windows 桌面程序",
      latin: "DESKTOP",
      does: "检查本机文件、文件夹与磁盘，运行后留意新进程。",
      install: "从 GitHub Releases 下载安装包",
    },
    {
      icon: "extension" as const,
      name: "Chrome / Edge 扩展",
      latin: "BROWSER",
      does: "浏览网页时自动用 Google Safe Browsing v5 检查网址风险。",
      install: "从发布页下载扩展包，按文档手动安装",
    },
  ];

  return (
    <div className="mt-9 grid gap-8 lg:grid-cols-12 lg:gap-10">
      <div className="lg:col-span-7">
        <div className="border border-rule bg-panel">
          <div className="border-b border-rule px-4 py-3 md:px-5">
            <span className="font-mono text-[11px] tracking-[0.16em] text-graphite uppercase">
              Google Safe Browsing v5
            </span>
          </div>
          <div className="px-4 py-5 md:px-5">
            <p className="max-w-[52ch] text-[15px] leading-[1.9] text-ink">
              打开网页之前，扩展会自动用 Google Safe Browsing v5
              检查当前网址的风险，命中已知危险站点时给出提醒。它检查的是
              <strong className="font-bold">网址</strong>，不是你电脑里的文件。
            </p>

            <div className="mt-5">
              <MonoLabel>两个独立组件</MonoLabel>
            </div>

            <ul className="mt-4 divide-y divide-rule border-y border-rule">
              {comps.map((c, i) => (
                <li key={c.name} className="flex gap-3.5 py-4">
                  <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center border border-rule bg-paper text-seal">
                    <Icon name={c.icon} className="h-[18px] w-[18px]" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                      <span className="font-mono text-[11px] tracking-[0.14em] text-mist">
                        {String(i + 1).padStart(2, "0")}
                      </span>
                      <h4 className="text-[15px] font-bold text-ink">{c.name}</h4>
                      <span className="font-mono text-[10.5px] tracking-[0.14em] text-mist">
                        {c.latin}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[13.5px] leading-[1.75] text-graphite">
                      {c.does}
                    </p>
                    <p className="mt-1.5 flex items-start gap-2 font-mono text-[11.5px] text-mist">
                      <Icon name="dash" className="mt-[3px] h-3 w-3 shrink-0" />
                      {c.install}
                    </p>
                  </div>
                </li>
              ))}
            </ul>

            <p className="mt-4 border-l-[3px] border-seal bg-seal-tint/55 px-4 py-3 text-[14px] leading-[1.8] text-seal">
              桌面程序与浏览器扩展是两个组件，各自独立安装、独立运行，装其中一个不会自动带上另一个。
            </p>
          </div>
        </div>

        <div className="mt-5 flex flex-wrap items-center gap-3">
          <a
            href={EXT_RELEASE}
            target="_blank"
            rel="noopener noreferrer"
            className="group inline-flex items-center gap-2.5 bg-seal px-5 py-3.5 text-[14.5px] font-bold text-paper transition-colors hover:bg-ink"
          >
            <Icon name="download" className="h-4 w-4" />
            下载扩展包
          </a>
          <a
            href={DOCS}
            target="_blank"
            rel="noopener noreferrer"
            className="group inline-flex items-center gap-2.5 border border-ink/25 px-5 py-3.5 text-[14.5px] font-medium text-ink transition-colors hover:border-ink hover:bg-ink hover:text-paper"
          >
            <Icon name="book" className="h-4 w-4" />
            安装说明（中文文档）
          </a>
        </div>

        <p className="mt-3.5 max-w-[58ch] text-[13px] leading-[1.8] text-mist">
          本项目没有已核实的浏览器商店页面，因此这里不提供「从商店安装」。请从发布页下载扩展包后，按文档手动加载。
        </p>
      </div>

      {/* 窄幅配图 */}
      <div className="lg:col-span-5">
        <figure className="border border-rule bg-panel">
          <div className="relative overflow-hidden">
            <img
              src="images/browser-card.jpg"
              alt="玻璃与纸面交界处的特写，示意浏览器与桌面两个独立组件"
              className="h-56 w-full object-cover opacity-90 md:h-64 lg:h-72"
              loading="lazy"
            />
            <div
              aria-hidden
              className="absolute inset-0 bg-gradient-to-t from-paper/70 via-transparent to-transparent mix-blend-multiply"
            />
          </div>
          <figcaption className="border-t border-rule px-4 py-3.5 font-mono text-[11.5px] leading-[1.7] text-mist">
            两个组件各管一段：桌面程序看文件与进程，扩展看网址。
          </figcaption>
        </figure>

        <div className="mt-5 border border-rule bg-panel px-4 py-4 md:px-5">
          <MonoLabel>扩展做什么 / 不做什么</MonoLabel>
          <ul className="mt-3.5 space-y-2.5 text-[13.5px] leading-[1.75]">
            <li className="flex gap-2.5 text-ink">
              <Icon name="check" className="mt-1 h-3.5 w-3.5 shrink-0 text-seal" />
              访问网页前检查网址风险
            </li>
            <li className="flex gap-2.5 text-ink">
              <Icon name="check" className="mt-1 h-3.5 w-3.5 shrink-0 text-seal" />
              命中已知危险站点时给出文字提醒
            </li>
            <li className="flex gap-2.5 text-graphite">
              <Icon name="dash" className="mt-1 h-3.5 w-3.5 shrink-0 text-mist" />
              不扫描你电脑里的文件
            </li>
            <li className="flex gap-2.5 text-graphite">
              <Icon name="dash" className="mt-1 h-3.5 w-3.5 shrink-0 text-mist" />
              不替代桌面程序的本地扫描与主动防御
            </li>
          </ul>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */

function DownloadSection({ state, rel }: { state: ReleaseState; rel: Release | null }) {
  const entries = [
    { icon: "download" as const, label: "Windows 发布页", sub: "安装包与历史版本", href: RELEASES },
    { icon: "book" as const, label: "中文使用文档", sub: "安装、配置与扫描说明", href: DOCS },
    { icon: "chat" as const, label: "问题反馈", sub: "提交 Issue", href: ISSUES },
    { icon: "scale" as const, label: "GPLv3 许可证", sub: "开源授权条款", href: LICENSE },
  ];

  const assetUrl =
    state === "ok" && rel && rel.tag && rel.asset
      ? `${RELEASES}/download/${encodeURIComponent(rel.tag)}/${encodeURIComponent(rel.asset)}`
      : RELEASES;

  return (
    <div className="mt-9 grid gap-8 lg:grid-cols-12 lg:gap-10">
      <div className="lg:col-span-7">
        {/* 发布信息 */}
        <div className="border border-ink/85 bg-panel">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule px-4 py-3 md:px-5">
            <span className="font-mono text-[11px] tracking-[0.16em] text-graphite uppercase">
              Release · 发布信息
            </span>
            <span className="font-mono text-[11px] text-mist">读自 GitHub Releases</span>
          </div>

          <div className="px-4 py-5 md:px-5">
            {state === "loading" && (
              <p className="slow-blink font-mono text-[13px] text-graphite">
                正在读取发布信息…
              </p>
            )}

            {state === "ok" && rel && (
              <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-3">
                <div>
                  <dt className="font-mono text-[11px] tracking-[0.12em] text-mist">版本号</dt>
                  <dd className="mt-1 font-mono text-[19px] font-medium text-ink">
                    {rel.tag || "—"}
                  </dd>
                </div>
                <div>
                  <dt className="font-mono text-[11px] tracking-[0.12em] text-mist">发布日期</dt>
                  <dd className="mt-1 font-mono text-[19px] font-medium text-ink">
                    {rel.date || "—"}
                  </dd>
                </div>
                <div className="min-w-0">
                  <dt className="font-mono text-[11px] tracking-[0.12em] text-mist">
                    安装包
                  </dt>
                  <dd className="mt-1 font-mono text-[14px] break-all text-ink">
                    {rel.asset || "—"}
                    {rel.size > 0 && (
                      <span className="text-mist"> · {mb(rel.size)}</span>
                    )}
                  </dd>
                </div>
              </dl>
            )}

            {state === "fail" && (
              <div className="flex flex-wrap items-center gap-3">
                <a
                  href={RELEASES}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-2 border border-ink px-4 py-2.5 text-[14px] font-bold text-ink transition-colors hover:bg-ink hover:text-paper"
                >
                  查看发布版本
                  <Icon name="external" className="h-3.5 w-3.5" />
                </a>
                <p className="max-w-[36ch] text-[13px] leading-[1.75] text-graphite">
                  当前无法读取发布信息，版本号、发布日期与安装包名以发布页为准。
                </p>
              </div>
            )}

            <div className="mt-6 flex flex-wrap gap-3">
              <a
                href={assetUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="group inline-flex items-center gap-2.5 bg-seal px-6 py-4 text-[15px] font-bold text-paper transition-colors hover:bg-ink"
              >
                <Icon name="download" className="h-4 w-4" />
                {state === "ok" && rel?.asset ? "下载安装包" : "前往发布页下载"}
              </a>
              <ButtonGhost href={REPO}>查看源代码</ButtonGhost>
            </div>
          </div>
        </div>

        {/* 四个入口 */}
        <ul className="mt-5 grid gap-px overflow-hidden border border-rule bg-rule sm:grid-cols-2">
          {entries.map((e) => (
            <li key={e.label}>
              <a
                href={e.href}
                target="_blank"
                rel="noopener noreferrer"
                className="group flex h-full items-start gap-3.5 bg-panel px-4 py-4 transition-colors hover:bg-seal-tint/60 md:px-5"
              >
                <span className="mt-0.5 text-seal">
                  <Icon name={e.icon} className="h-[18px] w-[18px]" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-2 text-[14.5px] font-bold text-ink">
                    {e.label}
                    <Icon
                      name="external"
                      className="h-3.5 w-3.5 text-mist transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5"
                    />
                  </span>
                  <span className="mt-1 block font-mono text-[11.5px] text-mist">
                    {e.sub}
                  </span>
                </span>
              </a>
            </li>
          ))}
        </ul>
      </div>

      {/* 侧注 */}
      <aside className="lg:col-span-5">
        <div className="border border-rule bg-paper/70 px-4 py-5 md:px-5">
          <MonoLabel tone="seal">安装之前</MonoLabel>
          <ol className="mt-4 space-y-4">
            {[
              {
                n: "01",
                t: "下载安装包",
                d: "在发布页选择适合你的版本，下载后核对文件名。",
              },
              {
                n: "02",
                t: "准备引擎与病毒库",
                d: "首次使用需要联网安装引擎并下载病毒库；之后更新病毒库时才需要联网。",
              },
              {
                n: "03",
                t: "选一个文件试扫",
                d: "先拿一个已知安全的文件走一遍流程，看清结果出现在哪里。",
              },
            ].map((s) => (
              <li key={s.n} className="relative flex gap-3.5 pl-0">
                <span className="flex h-7 w-7 shrink-0 items-center justify-center border border-rule bg-panel font-mono text-[10.5px] text-graphite">
                  {s.n}
                </span>
                <div className="min-w-0">
                  <p className="text-[14.5px] font-bold text-ink">{s.t}</p>
                  <p className="mt-1 max-w-[38ch] text-[13.5px] leading-[1.75] text-graphite">
                    {s.d}
                  </p>
                </div>
              </li>
            ))}
          </ol>
        </div>

        <p className="mt-4 max-w-[42ch] text-[13px] leading-[1.8] text-mist">
          本页只在打开时读取一次 GitHub 发布信息，不读取你电脑上的任何文件，也不发起扫描请求。
        </p>
      </aside>
    </div>
  );
}

/* ------------------------------------------------------------------ */

function Faq() {
  const items = [
    {
      q: "离线扫描要先准备什么？",
      a: "要先让引擎和病毒库都就绪：首次使用需要联网安装 ClamAV 引擎并下载病毒库。这两样准备好之后，断网也能扫描；只有更新病毒库时才需要联网。",
    },
    {
      q: "文件会自动上传吗？",
      a: "本地扫描不会，文件始终留在你的电脑上。云端查询默认先计算 SHA-256 指纹去比对已有报告；是否上传文件内容由你决定，程序不会在你不知情时上传。",
    },
    {
      q: "会关闭 Windows 自带防护吗？",
      a: "不会。VirusWise 不集成 Microsoft Defender 扫描引擎，也不会禁用或修改 Windows 自带防护。它可以和 Windows 安全中心同时运行。",
    },
  ];

  return (
    <div className="mt-8 border-t border-ink/85">
      {items.map((it) => (
        <details key={it.q} className="group border-b border-rule">
          <summary className="flex cursor-pointer list-none items-center gap-4 py-5 text-[15.5px] font-bold text-ink transition-colors hover:text-seal md:text-[16.5px]">
            <Icon
              name="chevron"
              className="h-4 w-4 shrink-0 text-mist transition-transform duration-200 group-open:rotate-180"
            />
            <span className="min-w-0 flex-1">{it.q}</span>
          </summary>
          <p className="max-w-[68ch] pr-4 pb-6 pl-8 text-[14.5px] leading-[1.9] text-graphite">
            {it.a}
          </p>
        </details>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ */

function Footer() {
  return (
    <footer
      className="border-t border-ink/85 bg-paper"
      style={{
        backgroundImage:
          'linear-gradient(rgba(244,242,237,0.88), rgba(244,242,237,0.94)), url("images/paper-texture.jpg")',
        backgroundSize: "cover",
        backgroundPosition: "center",
      }}
    >
      <div className="mx-auto max-w-[1440px] px-5 py-12 lg:px-12">
        <div className="grid gap-10 md:grid-cols-12">
          <div className="md:col-span-5">
            <div className="flex items-center gap-2.5 text-seal">
              <Logo className="h-7 w-7" />
              <span className="text-[16px] leading-none font-black text-ink">VirusWise</span>
            </div>
            <p className="mt-4 max-w-[30rem] text-[13.5px] leading-[1.85] text-graphite">
              面向 Windows 的开源安全工具：本机 ClamAV 扫描、可选 VirusTotal
              查询、主动防御，以及浏览器网址检查扩展。
            </p>
            <p className="mt-4 font-mono text-[11.5px] text-mist">
              GPLv3 · 源码公开 · 可自行编译
            </p>
          </div>

          <div className="md:col-span-7">
            <div className="grid gap-8 sm:grid-cols-2">
              <div>
                <p className="font-mono text-[11px] tracking-[0.16em] text-mist uppercase">
                  下载与使用
                </p>
                <ul className="mt-3.5 space-y-2.5 text-[14px]">
                  {[
                    { l: "Windows 发布页", h: RELEASES },
                    { l: "中文使用文档", h: DOCS },
                    { l: "扩展下载", h: EXT_RELEASE },
                  ].map((i) => (
                    <li key={i.l}>
                      <TextLink href={i.h}>{i.l}</TextLink>
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <p className="font-mono text-[11px] tracking-[0.16em] text-mist uppercase">
                  项目
                </p>
                <ul className="mt-3.5 space-y-2.5 text-[14px]">
                  {[
                    { l: "项目仓库", h: REPO },
                    { l: "问题反馈", h: ISSUES },
                    { l: "GPLv3 许可证", h: LICENSE },
                  ].map((i) => (
                    <li key={i.l}>
                      <TextLink href={i.h}>{i.l}</TextLink>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        </div>

        <div className="mt-10 flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-rule pt-5 font-mono text-[11.5px] text-mist">
          <span>VirusWise</span>
          <span aria-hidden>·</span>
          <span>本站不读取访客文件，不发起扫描请求</span>
          <span aria-hidden>·</span>
          <a
            href={LICENSE}
            target="_blank"
            rel="noopener noreferrer"
            className="underline decoration-rule underline-offset-4 hover:decoration-seal"
          >
            GPL-3.0
          </a>
        </div>
      </div>
    </footer>
  );
}

/* ------------------------------------------------------------------ */

export default function App() {
  const { state, rel } = useRelease();

  return (
    <div className="grain min-h-screen bg-paper text-ink antialiased">
      <Header />
      <main>
        <Hero state={state} rel={rel} />

        {/* 01 */}
        <Band className="pt-14 md:pt-20">
          <div className="pb-14 md:pb-20">
            <SectionHead
              id="scope"
              num="01"
              kicker="Scope of scan"
              title="我想检查一个文件，还是整块硬盘？"
              lead="两种引擎能覆盖的范围不一样，联网与发送内容也不一样。下面这张表把它们放在同一行里对照，联网和发送什么直接写在表内。"
            />
            <ScopeTable />
          </div>
        </Band>

        {/* 02 */}
        <Band className="pt-14 md:pt-20">
          <div className="pb-14 md:pb-20">
            <SectionHead
              id="defense"
              num="02"
              kicker="After launch"
              title="程序已经运行了，还能看什么？"
              lead="主动防御观察的是行为，不是名字。下面这条时间线说明一个新进程从被看到、被评估，到被记录或提醒的全过程，并附一条标为「示例」的事件。"
            />
            <div className="mt-9">
              <DefenseTimeline />
            </div>
          </div>
        </Band>

        {/* 03 */}
        <Band className="pt-14 md:pt-20">
          <div className="pb-14 md:pb-20">
            <SectionHead
              id="web"
              num="03"
              kicker="Browser layer"
              title="点开陌生链接前，有没有提醒？"
              lead="这一层由 Chrome / Edge 扩展负责，和 Windows 桌面程序是两个独立组件。"
            />
            <ExtensionSection />
          </div>
        </Band>

        {/* 下载 */}
        <Band className="pt-14 md:pt-20">
          <div className="pb-14 md:pb-20">
            <SectionHead
              id="download"
              num="04"
              kicker="Get it"
              title="从检查第一个文件开始。"
              lead="版本号、发布日期与安装包名都读自 GitHub 发布页；读取不到时，这里只显示「查看发布版本」，不填任何猜测的数据。"
            />
            <DownloadSection state={state} rel={rel} />
          </div>
        </Band>

        {/* FAQ */}
        <Band className="pt-14 md:pt-20">
          <div className="pb-14 md:pb-20">
            <SectionHead
              id="faq"
              num="05"
              kicker="Before you use it"
              title="会影响使用的三个问题"
            />
            <Faq />
          </div>
        </Band>
      </main>

      <Footer />
    </div>
  );
}
