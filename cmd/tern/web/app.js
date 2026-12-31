"use strict";

const el = id => document.getElementById(id);
const sendButton = el("send").querySelector("button");
const validName = s => /^[A-Za-z0-9._-]{1,96}$/.test(s) && s !== "." && s !== "..";
const statuses = {
  400: "请检查主题、频道或消息内容。",
  401: "网关令牌无效或已更换。",
  403: "当前身份没有权限。",
  409: "历史已过期。请核对缺失的消息，再重新连接以读取保留的历史。",
  413: "消息超过了 64 KiB。",
  429: "请求过多，请稍后重试。"
};
let session;
let media;

function show(id, text = "") {
  el(id).textContent = text;
  el(id).hidden = !text;
}

function setState(text, online = false) {
  el("state").textContent = text;
  el("state").classList.toggle("online", online);
  sendButton.disabled = !online || session.sending;
  el("message").disabled = !online;
  el("play").disabled = !online;
}

function closeSession(notice = "") {
  session?.controller.abort();
  session = null;
  stopVideo();
  el("topic").disabled = false;
  el("token").value = el("message").value = "";
  el("token").disabled = false;
  el("connect").hidden = false;
  el("leave").hidden = true;
  el("history").replaceChildren();
  el("position").textContent = "尚未订阅";
  setState("未连接");
  show("notice", notice);
  show("sendStatus");
}

async function api(s, path, options = {}) {
  const response = await fetch("/api/" + path, {
    cache: "no-store", credentials: "omit", redirect: "error",
    signal: s.controller.signal, ...options,
    headers: {Authorization: "Bearer " + s.token, ...options.headers}
  });
  if (!response.ok) throw Object.assign(new Error("HTTP"), {status: response.status});
  return response;
}

function deliver(s, block) {
  if (block.startsWith(":")) return;
  const payload = block.split("\n").find(line => line.startsWith("data: "))?.slice(6);
  if (block.startsWith("event: stopped")) {
    const status = payload === "denied" ? 403 : payload === "history_gap" ? 409 : 502;
    throw Object.assign(new Error("SSE"), {status});
  }
  const event = JSON.parse(payload);
  if (event.cursor === s.last) return;
  const item = document.createElement("section");
  const id = document.createElement("small");
  id.textContent = "#" + BigInt("0x" + event.cursor.slice(32));
  item.append(id, document.createTextNode(event.text ?? "[二进制消息]"));
  const history = el("history");
  const follow = history.scrollHeight - history.scrollTop - history.clientHeight < 60;
  history.append(item);
  while (history.childElementCount > 80) history.firstChild.remove();
  if (follow) history.scrollTop = history.scrollHeight;
  s.last = event.cursor;
  el("position").textContent = "已读至 " + id.textContent;
}

async function subscribe(s) {
  let retry = 0;
  while (session === s) {
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, s.controller.signal]);
    let timer;
    const refresh = () => {
      clearTimeout(timer);
      timer = setTimeout(() => controller.abort(), 35000);
    };
    try {
      refresh();
      const response = await api(s, "events/" + s.topic, {
        headers: s.last ? {"Last-Event-ID": s.last} : {}, signal
      });
      if (s !== session) return;
      setState("已连接", true);
      if (!s.last) el("position").textContent = "等待消息";
      show("notice");
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      for (;;) {
        const {value, done} = await reader.read();
        if (session !== s) return;
        if (done) break;
        refresh();
        buffer += decoder.decode(value, {stream: true});
        const blocks = buffer.split("\n\n");
        buffer = blocks.pop();
        for (const block of blocks) {
          deliver(s, block);
          if (block !== ": ready") retry = 0;
        }
      }
    } catch (err) {
      if (session !== s) return;
      if (err.status in statuses && err.status !== 429) {
        closeSession(statuses[err.status]);
        return;
      }
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
    if (session !== s) return;
    setState("重连中");
    show("notice", "连接中断，正在尝试恢复订阅。请勿重复发送未确认的消息。");
    const delay = Math.min(15000, 1000 * 2 ** retry++);
    await new Promise(resolve => setTimeout(resolve, delay + 300 * Math.random()));
  }
}

el("join").addEventListener("submit", event => {
  event.preventDefault();
  if (session) return;
  const topic = el("topic").value;
  if (!validName(topic)) return show("notice", "主题仅支持字母、数字、点、下划线和连字符，不能为 . 或 ..。");
  if (!window.AbortSignal?.any || !window.ReadableStream) {
    return show("notice", "请使用支持流式请求和 AbortSignal.any 的新版浏览器。");
  }
  session = {controller: new AbortController(), topic, token: el("token").value, last: "", sending: false};
  el("token").value = "";
  el("token").disabled = el("topic").disabled = true;
  el("connect").hidden = true;
  el("leave").hidden = false;
  el("history").replaceChildren();
  show("notice");
  setState("连接中");
  subscribe(session);
});

el("leave").addEventListener("click", () => closeSession());
window.addEventListener("pagehide", () => closeSession());

el("send").addEventListener("submit", async event => {
  event.preventDefault();
  const s = session;
  const input = el("message");
  const body = input.value;
  if (!s || sendButton.disabled || !body.trim()) return;
  show("sendStatus");
  sendButton.disabled = s.sending = true;
  try {
    await api(s, "publish/" + s.topic, {
      method: "POST", body,
      signal: AbortSignal.any([s.controller.signal, AbortSignal.timeout(20000)])
    });
    if (session === s && input.value === body) input.value = "";
  } catch (err) {
    if (session !== s) return;
    if (err.status === 401) return closeSession(statuses[401]);
    show("sendStatus", statuses[err.status] ?? "发送结果未知，请核对消息后再试。");
  } finally {
    s.sending = false;
    if (session === s) sendButton.disabled = el("message").disabled;
  }
});

function stopVideo() {
  if (!media) return;
  media.controller.abort();
  const video = el("player");
  video.pause();
  video.removeAttribute("src");
  video.load();
  URL.revokeObjectURL(media.url);
  media = null;
  video.hidden = el("stop").hidden = true;
  el("play").hidden = el("channel").disabled = el("format").disabled = false;
  el("videoState").textContent = "未加入";
  el("videoNotice").classList.remove("error");
  show("videoNotice", "先加入频道，等显示“等待推流”后再启动视频源。");
}
el("stop").addEventListener("click", stopVideo);

function waitFor(target, event, signal) {
  return new Promise((resolve, reject) => {
    const stop = new AbortController();
    const finish = ok => {
      stop.abort();
      if (ok) resolve(); else reject(new Error("MediaSource"));
    };
    const opts = {signal: stop.signal, once: true};
    target.addEventListener(event, () => finish(true), opts);
    target.addEventListener("error", () => finish(false), opts);
    signal.addEventListener("abort", () => finish(false), opts);
    if (signal.aborted) finish(false);
  });
}

el("watch").addEventListener("submit", async event => {
  event.preventDefault();
  if (!session || media || el("play").disabled) return;
  const channel = el("channel").value;
  if (!validName(channel)) return show("videoNotice", "请检查频道名。");
  const mime = el("format").value === "mp4"
    ? 'video/mp4; codecs="avc1.42C01E"' : 'video/webm; codecs="vp8"';
  if (!window.MediaSource || !MediaSource.isTypeSupported(mime)) {
    return show("videoNotice", "此浏览器不支持该视频格式，请换一种格式。");
  }
  const source = new MediaSource();
  const m = {url: URL.createObjectURL(source), controller: new AbortController()};
  media = m;
  const signal = m.controller.signal;
  const video = el("player");
  el("play").hidden = el("channel").disabled = el("format").disabled = true;
  el("stop").hidden = video.hidden = false;
  el("videoState").textContent = "正在加入";
  show("videoNotice");
  try {
    const opened = waitFor(source, "sourceopen", signal);
    video.src = m.url;
    await opened;
    const buffer = source.addSourceBuffer(mime);
    const response = await api(session, "watch/" + channel, {signal});
    if (media !== m) return;
    el("videoState").textContent = "等待推流";
    show("videoNotice", "现可启动推流端，播放器需要从头接收初始化片段。");
    const reader = response.body.getReader();
    let started = false;
    for (;;) {
      const {value, done} = await reader.read();
      if (media !== m) return;
      if (done) break;
      buffer.appendBuffer(value);
      await waitFor(buffer, "updateend", signal);
      if (media !== m) return;
      if (buffer.buffered.length && !started) {
        started = true;
        el("videoState").textContent = "接收中";
        show("videoNotice");
        video.play().catch(() => {
          if (media === m) show("videoNotice", "请点击播放器中的播放按钮。");
        });
      }
      if (buffer.buffered.length && video.currentTime > buffer.buffered.start(0) + 45) {
        buffer.remove(0, video.currentTime - 20);
        await waitFor(buffer, "updateend", signal);
      }
    }
    if (!started) throw new Error("No video");
    source.endOfStream();
    el("videoState").textContent = "推流已结束";
    show("videoNotice", "点击停止后可加入下一场直播。");
  } catch (err) {
    if (media !== m) return;
    stopVideo();
    el("videoNotice").classList.add("error");
    show("videoNotice", statuses[err.status] ?? "播放中断。请核对格式，在推流前重新加入。");
  }
});
