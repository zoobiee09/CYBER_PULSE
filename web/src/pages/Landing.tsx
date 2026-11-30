import { Link } from "react-router-dom";
import { Activity, Camera, Fingerprint, Lock, ShieldCheck, UserCheck, WifiOff, Eye } from "lucide-react";
import { HeroTrace, Logo } from "../components/Pulse";
import { Tip, spotlight } from "../components/Tip";

const catches = [
  { icon: Activity, color: "text-alarm", title: "Attacks nobody has seen before",
    body: "It learns what a normal week looks like for every person and device, so new tricks still stand out." },
  { icon: Fingerprint, color: "text-warn", title: "Stolen and guessed passwords",
    body: "A burst of failed logins followed by a success, or a login from a place someone has never used." },
  { icon: Camera, color: "text-net", title: "Hijacked cameras and sensors",
    body: "Smart devices can't run security software. CyberPulse watches their traffic instead, with nothing to install." },
  { icon: Lock, color: "text-agent", title: "Private data, kept private",
    body: "Names, computers and internal addresses become codes before the AI sees anything." },
];

const steps = [
  { name: "Watch", who: "Telemetry agent", body: "Reads logins, network traffic and programs, and compares them with the learned baseline using nine checks.",
    example: "In the camera demo: spots 22 failed logins in under a minute on a device that never receives any." },
  { name: "Understand", who: "Threat intel agent", body: "Puts the clues in order, checks attacker watchlists and names each technique from MITRE ATT&CK.",
    example: "Links the guesses, the login, the check-ins and the scan into one story, and finds both attacker addresses on watchlists." },
  { name: "Decide", who: "Response planner", body: "Writes the smallest set of actions that stops the attack, with notes on how to undo each one.",
    example: "Plans four steps: block two attacker addresses, switch off the hacked login, cut the camera off the network." },
  { name: "Act", who: "Antibody agent", body: "Blocks, stops and isolates. Anything that would disrupt work waits for your approval first.",
    example: "Blocks the attackers at once, then isolates the camera after your click." },
];

const stats = [
  { value: "48 min", label: "for an attacker to move from the first computer to others", source: "CrowdStrike, 2025" },
  { value: "241 days", label: "for a company to find and stop a breach", source: "IBM, 2025" },
  { value: "67%", label: "of the alerts a security team receives are never looked at", source: "Vectra AI, 2023" },
];

const trust = [
  { icon: UserCheck, title: "You approve the big steps", body: "Blocking an attacker happens at once. Cutting a device off or switching off a login waits for your click." },
  { icon: ShieldCheck, title: "Rules the AI can't override", body: "Core systems such as the gateway and login server can never be blocked, whatever the AI suggests." },
  { icon: Eye, title: "Every decision is explained", body: "Each agent writes down what it saw, what it decided and why, in a trail you can check later." },
  { icon: WifiOff, title: "Keeps working if the AI is down", body: "Built-in rules take over, and quiet days never call the AI at all, so they cost nothing." },
];

export default function Landing() {
  return (
    <div className="min-h-screen">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-5 py-5 md:px-8">
        <Logo />
        <nav className="flex items-center gap-6 text-[15px]">
          <a href="#how" className="hidden text-muted transition-all hover:text-net hover:glow-net sm:inline">How it works</a>
          <a href="#trust" className="hidden text-muted transition-all hover:text-net hover:glow-net sm:inline">Safety</a>
          <Tip content="Replay real attack patterns and watch the agents stop them, live." tone="vital" width={230}>
            <Link to="/dashboard" className="btn-primary">Open the live demo</Link>
          </Tip>
        </nav>
      </header>

      <main>
        <section className="mx-auto max-w-6xl px-5 pt-10 md:px-8 md:pt-16">
          <h1 className="font-vital text-[44px] font-semibold leading-[1.02] tracking-tight text-fg sm:text-6xl md:text-[78px]">
            <span className="block">Your network has a pulse.</span>
            <span className="block">CyberPulse notices when it changes.</span>
          </h1>
          <p className="mt-6 max-w-2xl text-lg text-muted md:text-xl">
            Four AI agents watch your logins, devices and traffic, work out what an attack is doing, and stop it.
            They ask you before anything drastic, and they never see your people's names.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Tip title="The show-stopper demo" content="A lobby camera is broken into with its factory password, joins a botnet and starts scanning the office. CyberPulse stops it in about a minute." tone="alarm" width={300}>
              <Link to="/dashboard" className="btn-primary">Watch it stop a hacked camera</Link>
            </Tip>
            <Tip content="Four agents, one hand-over each, with you in charge of the big decisions." tone="net" width={240}>
              <a href="#how" className="btn-ghost">See how it works</a>
            </Tip>
          </div>
        </section>

        <section className="mx-auto mt-10 max-w-6xl px-5 md:px-8" aria-label="An attack on the network, as CyberPulse sees it">
          <div className="panel overflow-hidden px-2 py-4 shadow-[0_0_60px_-20px_rgb(var(--vital)/0.5)] md:px-4">
            <HeroTrace />
          </div>
        </section>

        <section className="mx-auto mt-24 max-w-6xl px-5 md:px-8">
          <h2 className="font-vital text-4xl font-semibold text-fg">What it catches</h2>
          <div className="mt-8 grid gap-x-12 gap-y-8 md:grid-cols-2">
            {catches.map(({ icon: Icon, color, title, body }) => (
              <div key={title} onMouseMove={spotlight}
                   className="spotlight group flex gap-4 rounded-xl border border-line/50 p-5 transition-all duration-300 hover:border-net/40 hover:shadow-[0_0_30px_-10px_rgb(var(--net)/0.7)]">
                <Icon className={`mt-1 h-6 w-6 shrink-0 transition-transform duration-300 group-hover:scale-125 ${color}`} style={{ filter: "drop-shadow(0 0 6px currentColor)" }} aria-hidden="true" />
                <div>
                  <h3 className="text-xl font-semibold text-fg">{title}</h3>
                  <p className="mt-1.5 text-muted">{body}</p>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section id="how" className="mx-auto mt-24 max-w-6xl scroll-mt-8 px-5 md:px-8">
          <h2 className="font-vital text-4xl font-semibold text-fg">How it works</h2>
          <p className="mt-3 max-w-2xl text-muted">
            Each agent does one job and hands over to the next, like a small security team on a night shift.
            If nothing looks unusual, the work stops after the first step.
          </p>
          <ol className="mt-10 grid gap-8 md:grid-cols-4 md:gap-6">
            {steps.map((s, i) => (
              <Tip key={s.name} title={`${s.name} in the camera demo`} content={s.example} tone={i === 1 || i === 2 ? "agent" : "vital"} width={280}>
              <li tabIndex={0} className="group relative -m-3 cursor-help rounded-xl p-3 transition-all duration-300 hover:bg-raised/60">
                <div className="flex items-center gap-3">
                  <span className={`flex h-9 w-9 items-center justify-center rounded-full border font-vital text-lg font-semibold transition-all duration-300 group-hover:scale-110
                    ${i === 0 || i === 3 ? "border-vital/60 text-vital group-hover:ring-glow-vital" : "border-agent/60 text-agent group-hover:ring-glow-agent"}`}>{i + 1}</span>
                  {i < 3 && <span className="hidden h-px flex-1 bg-line md:block" aria-hidden="true" />}
                </div>
                <h3 className="mt-4 font-vital text-3xl font-semibold text-fg">{s.name}</h3>
                <p className="text-[15px] text-faint">{s.who}</p>
                <p className="mt-2 text-muted">{s.body}</p>
              </li>
              </Tip>
            ))}
          </ol>
          <p className="mt-8 text-[15px] text-faint">
            Purple steps use AI reasoning. Green steps are fixed rules: fast, predictable and impossible to talk into anything.
          </p>
        </section>

        <section className="mx-auto mt-24 max-w-6xl px-5 md:px-8">
          <h2 className="font-vital text-4xl font-semibold text-fg">Why small teams need it</h2>
          <div className="mt-8 grid gap-6 md:grid-cols-3">
            {stats.map((s) => (
              <figure key={s.value} className="group border-l-2 border-alarm/60 pl-5 transition-all duration-300 hover:border-alarm hover:shadow-[-8px_0_20px_-10px_rgb(var(--alarm))]">
                <div className="font-vital text-6xl font-semibold text-fg transition-all duration-300 group-hover:text-alarm group-hover:glow-alarm">{s.value}</div>
                <figcaption className="mt-2 text-muted">{s.label}</figcaption>
                <p className="mt-2 text-[13px] text-faint">{s.source}</p>
              </figure>
            ))}
          </div>
        </section>

        <section id="trust" className="mx-auto mt-24 max-w-6xl scroll-mt-8 px-5 md:px-8">
          <h2 className="font-vital text-4xl font-semibold text-fg">Built so you can trust it</h2>
          <div className="mt-8 grid gap-4 sm:grid-cols-2">
            {trust.map(({ icon: Icon, title, body }) => (
              <div key={title} onMouseMove={spotlight} className="panel panel-hover spotlight group flex gap-4 p-6">
                <Icon className="mt-0.5 h-6 w-6 shrink-0 text-vital transition-transform duration-300 group-hover:scale-125" style={{ filter: "drop-shadow(0 0 6px #2BFFA3)" }} aria-hidden="true" />
                <div>
                  <h3 className="text-lg font-semibold text-fg">{title}</h3>
                  <p className="mt-1 text-muted">{body}</p>
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="mx-auto mt-24 max-w-6xl px-5 md:px-8">
          <div onMouseMove={spotlight} className="panel panel-hover spotlight flex flex-col items-start justify-between gap-6 p-8 md:flex-row md:items-center md:p-10">
            <div>
              <h2 className="font-vital text-4xl font-semibold text-fg">See it work on a real attack pattern</h2>
              <p className="mt-2 max-w-xl text-muted">
                Replay a password attack, an overnight data theft or a hijacked camera, or upload your own log file.
              </p>
            </div>
            <Link to="/dashboard" className="btn-primary shrink-0">Open the live demo</Link>
          </div>
        </section>
      </main>

      <footer className="mx-auto mt-20 max-w-6xl border-t border-line px-5 py-8 text-[14px] text-faint md:px-8">
        Built by Zoobia Siddiqui for Team Antibody, Agentic AI Hackathon 2026, Ulster University.
        Statistics from CrowdStrike, IBM and Vectra AI reports. Demo scenarios use simulated logs modelled on real attacks.
      </footer>
    </div>
  );
}
