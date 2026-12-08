import { base64, ByteStream, concat, deadline, deferred, delay, hex, peerBytes, peerId, random, unbase64, utf8 } from "./bytes.js";
import { sign } from "./identity.js";
import { signPeerRecord, verifyPeerRecord } from "./wire.js";

const PROTOCOL = "fileshare-webrtc/1";
const AUTH = utf8("fileshare v2 rendezvous auth\0");
const MAX_FRAME = 2 * 1024 * 1024;
const MAX_SIGNAL = 16 * 1024;
const PACKET = 16 * 1024;
const BUFFER = 256 * 1024;
const MAX_LINKS = 8;
const NAMEPLATE = /^[A-Za-z0-9_]{1,32}$/;
const TIMEOUT = 8_000;

function validChannel(chan, parity) {
  return Number.isInteger(chan) && chan > 0 && chan <= 0xffffffff && (chan % 2) === parity;
}

function signalData(data) {
  if (data?.protocol !== PROTOCOL || utf8(JSON.stringify(data)).length > MAX_SIGNAL) return;
  const fields = Object.keys(data.signal ?? {});
  if (fields.length !== 1) return;
  const [type] = fields;
  const value = data.signal[type];
  if (!value || typeof value.id !== "string" || !/^[0-9a-f]{32}$/.test(value.id)) return;
  if (type === "candidate") {
    const candidate = value.ice;
    if (typeof candidate?.candidate === "string" && candidate.candidate.startsWith("candidate:")
        && candidate.candidate.length <= 1024 && !/[\r\n\0]/.test(candidate.candidate)
        && (candidate.sdpMid == null || typeof candidate.sdpMid === "string" && candidate.sdpMid.length <= 64)
        && (candidate.sdpMLineIndex == null || candidate.sdpMLineIndex === 0)
        && (candidate.usernameFragment == null || typeof candidate.usernameFragment === "string"
          && candidate.usernameFragment.length <= 256)) {
      return { type, ...value };
    }
  } else if (type === "offer" || type === "answer") {
    if (typeof value.sdp !== "string" || utf8(value.sdp).length > 14 * 1024
        || !value.sdp.startsWith("v=0\r\n") || value.sdp.includes("\0")) return;
    const lines = value.sdp.split("\n");
    const media = lines.filter((line) => line.startsWith("m="));
    if (media.length !== 1 || !media[0].startsWith("m=application ")
        || lines.filter((line) => line.startsWith("a=candidate:")).length > 64) return;
    return { type, id: value.id, sdp: value.sdp };
  }
}

// TURN logins issued in `welcome`: { urls, username, password, expires }.
function issuedTurn(list) {
  if (!Array.isArray(list)) return [];
  const now = Date.now() / 1000;
  const out = [];
  for (const c of list.slice(0, 4)) {
    if (!c || typeof c.username !== "string" || typeof c.password !== "string" || !Array.isArray(c.urls)) continue;
    if (c.username.length > 256 || c.password.length > 256 || !(c.expires > now)) continue;
    const urls = c.urls.slice(0, 8).filter((u) => typeof u === "string" && u.length < 512 && /^turns?:[^@\s]+$/.test(u));
    if (urls.length) out.push({ urls, username: c.username, credential: c.password });
  }
  return out;
}

function iceServers(limits, turnLogins = []) {
  const values = (field) => Array.isArray(limits[field]) ? limits[field].slice(0, 16) : [];
  const stun = values("stun").filter((url) => typeof url === "string" && url.length < 1024
    && /^stuns?:[^/?#@\s]+$/.test(url)).map((urls) => ({ urls }));
  const turn = [];
  for (const entry of values("turn")) {
    if (typeof entry !== "string" || entry.length > 1024) continue;
    const match = /^(turns?):(?:\/\/)?([^@]+)@([^@]+)$/.exec(entry);
    if (!match) continue;
    try {
      const url = new URL(`http://${match[2]}@${match[3]}`);
      if (url.username && url.password && url.pathname === "/" && !url.hash) {
        turn.push({
          urls: `${match[1]}:${match[3]}`,
          username: decodeURIComponent(url.username),
          credential: decodeURIComponent(url.password),
        });
      }
    } catch { /* An invalid advertised ICE server cannot disable local candidates. */ }
  }
  return [...stun, ...issuedTurn(turnLogins), ...turn];
}

async function writable(sendable, ready, limit = BUFFER) {
  const expires = performance.now() + 15_000;
  do {
    if (!ready()) throw new Error("Link closed");
    if (sendable.bufferedAmount <= limit) return;
    await delay(12);
  } while (performance.now() < expires);
  throw new Error("Link send buffer did not drain");
}

class Direct {
  constructor(rendezvous, peer, id) {
    this.rendezvous = rendezvous;
    this.peer = peer;
    this.id = id;
    this.key = peer + "/" + id;
    this.pendingAnswer = deferred();
    this.open = deferred();
    this.open.promise.catch(() => {});
    this.candidates = [];
    this.candidateCount = 0;
    this.candidateChain = Promise.resolve();
    try {
      this.pc = new RTCPeerConnection({ iceServers: iceServers(rendezvous.limits, rendezvous.turn) });
    } catch {
      this.pc = new RTCPeerConnection();
    }
    const dc = this.pc.createDataChannel("fileshare-v2", { negotiated: true, id: 0, ordered: true });
    dc.binaryType = "arraybuffer";
    this.stream = new ByteStream(async (bytes) => {
      for (let offset = 0; offset < bytes.length; offset += PACKET) {
        await writable(dc, () => dc.readyState === "open");
        dc.send(bytes.subarray(offset, offset + PACKET));
      }
    }, () => {
      rendezvous.direct.delete(this.key);
      dc.close();
      this.pc.close();
      this.open.reject(new Error("WebRTC channel closed"));
    }, "WebRTC");
    dc.onopen = () => this.open.resolve(this.stream);
    dc.onerror = () => this.stream.close(new Error("WebRTC channel failed"));
    dc.onclose = () => this.stream.close();
    dc.onmessage = ({ data }) => {
      if (!(data instanceof ArrayBuffer) || !data.byteLength || data.byteLength > PACKET) {
        this.stream.close(new Error("Invalid WebRTC packet"));
      } else {
        this.stream.push(new Uint8Array(data));
      }
    };
    this.pc.ondatachannel = () => this.stream.close(new Error("Unexpected WebRTC channel"));
    this.pc.onconnectionstatechange = () => {
      if (["closed", "failed"].includes(this.pc.connectionState)) this.stream.close();
    };
  }

  acceptSignal(value) {
    if (value.type === "answer") this.pendingAnswer.resolve(value.sdp);
    if (value.type !== "candidate" || this.candidateCount >= 64) return;
    this.candidateCount++;
    if (this.pc.remoteDescription) {
      this.candidateChain = this.candidateChain.then(() => this.pc.addIceCandidate(value.ice))
        .catch(() => this.stream.close(new Error("Invalid ICE candidate")));
    } else {
      this.candidates.push(value.ice);
    }
  }

  async setRemote(type, sdp) {
    await this.pc.setRemoteDescription({ type, sdp });
    const candidates = this.candidates.splice(0);
    for (const ice of candidates) await this.pc.addIceCandidate(ice);
  }

  async sendDescription(type) {
    await this.pc.setLocalDescription(type === "offer" ? await this.pc.createOffer() : await this.pc.createAnswer());
    const done = deferred();
    const update = () => {
      if (this.pc.iceGatheringState === "complete") done.resolve();
    };
    this.pc.addEventListener("icegatheringstatechange", update);
    update();
    try {
      await deadline(done.promise, 2400, "ICE gathering");
    } catch { /* SDP includes the candidates gathered so far. */ }
    finally { this.pc.removeEventListener("icegatheringstatechange", update); }
    const data = { protocol: PROTOCOL, signal: { [type]: { id: this.id, sdp: this.pc.localDescription.sdp } } };
    if (!signalData(data) || utf8(JSON.stringify(data)).length > this.rendezvous.maxSignal) {
      throw new Error("WebRTC description exceeds rendezvous limits");
    }
    this.rendezvous.send({ t: "signal", to: this.peer, data });
  }

  async link(offer) {
    try {
      const stream = await deadline((async () => {
        if (offer) {
          await this.setRemote("offer", offer);
          await this.sendDescription("answer");
        } else {
          await this.sendDescription("offer");
          await this.setRemote("answer", await this.pendingAnswer.promise);
        }
        return this.open.promise;
      })(), TIMEOUT, "WebRTC connection timed out");

      // ICE stats are advisory and vary between browser implementations.
      try {
        const stats = await deadline(this.pc.getStats(), 500, "ICE statistics timed out");
        for (const transport of stats.values()) {
          if (transport.type !== "transport") continue;
          const pair = stats.get(transport.selectedCandidatePairId);
          if ([pair?.localCandidateId, pair?.remoteCandidateId]
            .some((id) => stats.get(id)?.candidateType === "relay")) stream.info = "WebRTC via TURN";
        }
      } catch { /* The connection can still be used. */ }
      return stream;
    } catch (error) {
      this.stream.close(error);
      throw error;
    } finally {
      this.pendingAnswer.resolve(undefined);
    }
  }
}

export class Rendezvous {
  constructor(url, identity, { link, allow, disconnected, rtc = true } = {}) {
    this.url = new URL(url);
    if (!["ws:", "wss:"].includes(this.url.protocol) || this.url.username || this.url.password) {
      throw new Error("Invalid rendezvous URL");
    }
    this.identity = identity;
    this.peer = peerId(identity.publicKey);
    this.onLink = link;
    this.allow = allow ?? (() => true);
    this.disconnected = disconnected;
    this.rtc = rtc && typeof RTCPeerConnection !== "undefined";
    this.direct = new Map();
    this.relay = new Map();
    this.requests = new Map();
    this.nextRequest = 0;
    this.nextChannel = 1;
    this.limits = {};
    this.turn = [];
    this.maxSignal = MAX_SIGNAL;
    this.online = false;
  }

  get addresses() {
    const authority = this.url.host;
    const addresses = [];
    if (this.rtc) addresses.push(`webrtc://${authority}/${this.peer}`);
    if (this.limits.relay_bytes_per_sec > 0) addresses.push(`relay+${this.url.protocol}//${authority}/${this.peer}`);
    return addresses;
  }

  async connect() {
    if (this.online) return;
    if (this.connecting) return this.connecting;
    const socket = new WebSocket(this.url);
    socket.binaryType = "arraybuffer";
    this.socket = socket;
    const ready = deferred();
    let challenged = false;
    socket.onmessage = ({ data }) => {
      if (socket !== this.socket) return;
      try {
        if (data instanceof ArrayBuffer) {
          if (!this.online || data.byteLength < 4 || data.byteLength > 65540) throw new Error("Invalid relay frame");
          const chan = new DataView(data).getUint32(0);
          this.relay.get(chan)?.stream.push(new Uint8Array(data, 4));
          return;
        }
        if (typeof data !== "string" || data.length > MAX_FRAME) throw new Error("Invalid rendezvous frame");
        const message = JSON.parse(data);
        if (!this.online) {
          if (message.t === "challenge" && !challenged) {
            challenged = true;
            this.authenticate(message).catch((error) => { ready.reject(error); socket.close(); });
          } else if (message.t === "welcome" && challenged) {
            this.turn = Array.isArray(message.turn) ? message.turn : [];
            this.online = true;
            ready.resolve();
          } else {
            throw new Error("Rendezvous authentication failed");
          }
        } else {
          this.handle(message);
        }
      } catch (error) {
        ready.reject(error);
        socket.close();
      }
    };
    socket.onclose = () => {
      if (socket !== this.socket) return;
      ready.reject(new Error("Rendezvous connection closed"));
      const wasOnline = this.online;
      this.online = false;
      for (const request of this.requests.values()) request.reject(new Error("Rendezvous connection closed"));
      for (const { stream } of this.relay.values()) stream.close();
      // A signalling outage cannot interrupt an already established data channel.
      if (wasOnline) this.disconnected?.();
    };
    this.connecting = deadline(ready.promise, TIMEOUT, "Rendezvous connection timed out");
    try {
      await this.connecting;
    } catch (error) {
      socket.close();
      throw error;
    } finally {
      this.connecting = undefined;
    }
  }

  async authenticate(message) {
    const nonce = unbase64(message.nonce, 32);
    if (nonce.length !== 32) throw new Error("Invalid rendezvous challenge");
    this.limits = message.limits ?? {};
    const limit = this.limits.max_signal_bytes;
    this.maxSignal = Number.isSafeInteger(limit) && limit >= 0 ? Math.min(MAX_SIGNAL, limit) : MAX_SIGNAL;
    const sig = await sign(this.identity, concat(AUTH, nonce, utf8(this.url.host)));
    this.send({ t: "auth", peer: this.peer, sig: base64(sig) });
  }

  send(message) {
    if (this.socket?.readyState !== WebSocket.OPEN || this.socket.bufferedAmount > MAX_FRAME) {
      throw new Error("Rendezvous is unavailable");
    }
    this.socket.send(JSON.stringify(message));
  }

  async request(message) {
    if (this.requests.size >= MAX_LINKS) throw new Error("Too many rendezvous requests");
    const id = ++this.nextRequest;
    const result = deferred();
    this.requests.set(id, result);
    try {
      this.send({ ...message, id });
      return await deadline(result.promise, TIMEOUT, "Rendezvous request timed out");
    } finally {
      this.requests.delete(id);
    }
  }

  /**
   * Publish our signed record: keys and addresses only. The device name is
   * never given to the server; peers learn it inside the encrypted session.
   */
  async publish() {
    const ttl = this.limits.record_ttl_secs;
    const seconds = Number.isSafeInteger(ttl) ? Math.min(900, Math.max(1, ttl)) : 900;
    const bytes = await signPeerRecord({
      peer: this.identity.publicKey,
      seq: Date.now(),
      expiresAt: Math.floor(Date.now() / 1000) + seconds,
      name: null,
      handle: null,
      addresses: this.addresses,
    }, this.identity);
    this.send({ t: "publish", record: base64(bytes) });
  }

  async claim(previous) {
    const response = await this.request({ t: "claim_nameplate", nameplate: previous });
    if (response.t !== "nameplate" || !NAMEPLATE.test(response.nameplate)) throw new Error("Invalid rendezvous nameplate");
    return response.nameplate;
  }

  release(nameplate) {
    if (nameplate && NAMEPLATE.test(nameplate) && this.online) {
      this.send({ t: "release_nameplate", nameplate });
    }
  }

  async #parseRecords(response) {
    if (response.t !== "records" || !Array.isArray(response.records) || response.records.length > 64) {
      throw new Error("Invalid rendezvous records");
    }
    const records = [];
    for (const value of response.records) {
      try {
        records.push(await verifyPeerRecord(unbase64(value, 16 * 1024)));
      } catch { /* Untrusted or expired discovery hint. */ }
    }
    return records.sort((a, b) => a.seq === b.seq ? 0 : a.seq > b.seq ? -1 : 1);
  }

  async lookup(peer) {
    const response = await this.request({ t: "lookup", peer });
    return this.#parseRecords(response);
  }

  async lookupNameplate(nameplate) {
    const response = await this.request({ t: "lookup_nameplate", nameplate });
    return this.#parseRecords(response);
  }

  handle(message) {
    const request = this.requests.get(message.id);
    if (request) {
      if (message.t === "error") request.reject(new Error("Rendezvous request was rejected"));
      else request.resolve(message);
      return;
    }
    const { chan } = message;
    if (message.t === "relay_ready") this.relay.get(chan)?.ready.resolve();
    if (message.t === "relay_close") this.relay.get(chan)?.stream.close();
    if (message.t !== "relay_incoming" && message.t !== "signal") return;
    try { peerBytes(message.from); } catch { return; }
    if (message.from === this.peer) return;
    if (message.t === "relay_incoming") {
      if (!validChannel(chan, 0) || this.relay.has(chan)) return;
      if (!(this.limits.relay_bytes_per_sec > 0) || this.relay.size >= MAX_LINKS || !this.allow(message.from)) {
        this.send({ t: "relay_close", chan });
        return;
      }
      const { stream, ready } = this.relayLink(chan);
      this.send({ t: "relay_accept", chan });
      ready.resolve();
      this.offerLink(stream, message.from);
      return;
    }
    if (!this.rtc) return;
    const value = signalData(message.data);
    if (!value) return;
    const key = message.from + "/" + value.id;
    const existing = this.direct.get(key);
    if (existing) {
      existing.acceptSignal(value);
    } else if (value.type === "offer" && this.direct.size < MAX_LINKS && this.allow(message.from)) {
      try {
        const incoming = this.newDirect(message.from, value.id);
        incoming.link(value.sdp).then((stream) => this.offerLink(stream, message.from)).catch(() => {});
      } catch { /* Malformed or unsupported WebRTC setup. */ }
    }
  }

  offerLink(stream, peer) {
    Promise.resolve().then(() => this.onLink?.(stream, peer)).catch((error) => stream.close(error));
  }

  newDirect(peer, id) {
    if (this.direct.size >= MAX_LINKS) throw new Error("Too many WebRTC connections");
    const connection = new Direct(this, peer, id);
    this.direct.set(connection.key, connection);
    return connection;
  }

  relayLink(chan) {
    const bps = this.limits.relay_bytes_per_sec;
    if (!(bps > 0)) throw new Error("Rendezvous relay is unavailable");
    const socket = this.socket;
    const ready = deferred();
    ready.promise.catch(() => {});
    const payloadLimit = Math.min(PACKET, Math.max(1, Math.floor(bps)));
    const stream = new ByteStream(async (bytes) => {
      for (let offset = 0; offset < bytes.length; offset += payloadLimit) {
        const payload = bytes.subarray(offset, offset + payloadLimit);
        await writable(socket, () => socket.readyState === WebSocket.OPEN && this.relay.has(chan), PACKET * 2);
        // Keep a small burst and stay within the advertised shared quota.
        const now = performance.now();
        const scheduled = Math.max(now - 15, this.relaySchedule ?? now);
        this.relaySchedule = scheduled + payload.length * 1000 / bps;
        if (scheduled > now) await delay(scheduled - now);
        const frame = new Uint8Array(4 + payload.length);
        new DataView(frame.buffer).setUint32(0, chan);
        frame.set(payload, 4);
        socket.send(frame);
      }
    }, () => {
      this.relay.delete(chan);
      ready.reject(new Error("Rendezvous relay closed"));
      if (this.online && this.socket === socket) {
        try { this.send({ t: "relay_close", chan }); } catch { /* Already closed. */ }
      }
    }, "Rendezvous relay");
    const link = { stream, ready };
    this.relay.set(chan, link);
    return link;
  }

  async dialRelay(peer) {
    if (!(this.limits.relay_bytes_per_sec > 0) || this.relay.size >= MAX_LINKS) {
      throw new Error("Rendezvous relay is unavailable");
    }
    while (this.relay.has(this.nextChannel)) this.nextChannel = (this.nextChannel + 2) >>> 0;
    const chan = this.nextChannel;
    this.nextChannel = (chan + 2) >>> 0;
    const { stream, ready } = this.relayLink(chan);
    try {
      this.send({ t: "relay_open", to: peer, chan });
      await deadline(ready.promise, TIMEOUT, "Rendezvous relay timed out");
      return stream;
    } catch (error) {
      stream.close(error);
      throw error;
    }
  }

  routes(peer, addresses) {
    return {
      rtc: this.rtc && addresses.includes(`webrtc://${this.url.host}/${peer}`),
      relay: addresses.includes(`relay+${this.url.protocol}//${this.url.host}/${peer}`),
    };
  }

  async dial(peer, routes) {
    await this.connect();
    if (routes.rtc) {
      try { return await this.newDirect(peer, hex(random(16))).link(); }
      catch (error) { if (!routes.relay) throw error; }
    }
    if (routes.relay) return this.dialRelay(peer);
    throw new Error("No compatible path through this rendezvous server");
  }

  close() {
    for (const direct of this.direct.values()) direct.stream.close();
    for (const relay of this.relay.values()) relay.stream.close();
    this.socket?.close();
  }
}
