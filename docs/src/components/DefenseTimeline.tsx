import { useEffect, useState } from "react";
import { Icon } from "./bits";

type Phase = "paused" | "waiting" | "released" | "expired";

// The illustrated files and process are local examples, never system data.
function Folder() {
  return <svg className="folder-art" viewBox="0 0 420 210" aria-hidden="true">
    <defs>
      <linearGradient id="face" x2="0.3" y2="1"><stop stopColor="#58cab9"/><stop offset="1" stopColor="#078376"/></linearGradient>
      <pattern id="lines" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(30)"><path stroke="#fff" opacity=".28" d="M0 0v5"/></pattern>
    </defs>
    <g transform="rotate(-7 210 110)">
      <path fill="#12635b" stroke="#0c514b" strokeWidth="2" d="M92 159 75 42q-1-10 10-10h76l23 20h136q12 0 12 12l7 104Z"/>
      <g transform="rotate(14 230 110)">
        <rect x="159" y="11" width="145" height="147" rx="6" fill="#f9fcf8" stroke="#458d85" strokeWidth="2"/>
        <path d="M177 32h69m-69 10h101m-101 11h72" stroke="#8cb7ae" strokeWidth="4"/>
      </g>
      <path fill="#d6ece5" stroke="#458d85" strokeWidth="2" d="M108 68h204v101H108z"/>
      <path id="front" fill="url(#face)" stroke="#0b665d" strokeWidth="2" d="M92 171l13-81q2-10 13-10h91l22-15h117q10 0 8 11l-18 98q-2 9-11 9H103q-13 0-11-12Z"/>
      <use href="#front" fill="url(#lines)" opacity=".12"/>
      <path d="M120 99h47m-48 9h27" stroke="#ddfff3" strokeWidth="4"/>
    </g>
    <g transform="translate(315 57)"><circle r="35" fill="#ffbc55" stroke="#754516" strokeWidth="2"/><circle r="28" fill="none" stroke="#ffe7af" strokeWidth="2"/><path d="M-7-12v24M7-12v24" stroke="#523511" strokeWidth="8"/></g>
  </svg>;
}

export default function DefenseTimeline() {
  const [phase, setPhase] = useState<Phase>("paused");
  const [seconds, setSeconds] = useState(30);
  const [round, setRound] = useState(0);
  const done = phase === "released" || phase === "expired";
  useEffect(() => {
    if (done) return;
    const deadline = Date.now() + 30000;
    const timer = window.setInterval(() => {
      const left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      setSeconds(left);
      if (!left) setPhase("expired");
    }, 250);
    return () => window.clearInterval(timer);
  }, [done, round]);

  function replay() {
    setSeconds(30);
    setRound(n => n + 1);
    setPhase("paused");
  }
  const title = { paused: "已暂停批量删除", waiting: "等待自动恢复", released: "已放行这一次", expired: "程序已自动恢复" }[phase];
  return <section className="stage" aria-label="批量删除拦截模拟">
    <div className="stage-top"><span><i/> 交互演示</span><button onClick={replay}><Icon name="refresh"/>重新演示</button></div>
    <Folder/>
    <div className="notice">
      <div className="notice-head"><span className={done ? "symbol restored" : "symbol"}><Icon name={done ? "arrow" : "alert"}/></span>
        <h2 aria-live="polite">{title}</h2><span className="timer">{done ? "结束" : `${seconds} 秒`}</span>
      </div>
      <div className="process"><Icon name="file"/> cleanup-demo.exe <span>模拟程序</span></div>
      <p>{done ? "程序可以继续删除文件。此次演示未改动你的电脑。" : phase === "waiting" ? "倒计时结束后，程序将自动恢复，可能继续删除。" : "1 秒内已删除 5 个文件。恢复后，程序可能继续删除。"}</p>
      <div className="actions">{done ? <button className="primary small" onClick={replay}>再试一次 <Icon name="refresh"/></button> : <>
        <button className="plain" disabled={phase === "waiting"} onClick={() => setPhase("waiting")}>{phase === "waiting" ? "等待中…" : "等待自动恢复"}</button>
        <button className="primary small" onClick={() => setPhase("released")}>仅本次放行</button>
      </>}</div>
      <div className="meter" style={{width: `${done ? 0 : seconds / 30 * 100}%`}}/>
    </div>
    <div className="caption">模拟场景 · 30 秒后自动恢复 · 不读取你的文件</div>
  </section>;
}
