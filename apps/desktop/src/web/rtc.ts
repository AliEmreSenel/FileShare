// The program's WebRTC connections, which only a page can have
// (crates/fileshare-web/src/peer.rs).
import { decode, encode, In, Out, sent, type Message } from './messages';

interface About {
  servers: RTCIceServer[];
  label: string;
  /** How long to look for ways to reach us, in ms. */
  gather: number;
}

type Asked = { describe: string | null } | { answered: string } | { candidate: RTCIceCandidateInit };

export interface Peer {
  hear(m: Message): void;
  /** Without a word to the program. */
  stop(): void;
}

export function makePeer(id: number, data: ArrayBuffer, tell: (m: Message) => void): Peer {
  const { servers, label, gather } = JSON.parse(decode(data)) as About;
  let pc: RTCPeerConnection;
  try {
    pc = new RTCPeerConnection({ iceServers: servers });
  } catch {
    // It doesn't like one of them.
    pc = new RTCPeerConnection();
  }
  const channel = pc.createDataChannel(label, { negotiated: true, id: 0, ordered: true });
  channel.binaryType = 'arraybuffer';

  let over = false;
  const stop = () => {
    over = true;
    // What's still to be sent goes first.
    channel.onclose = () => pc.close();
    channel.close();
    setTimeout(() => pc.close(), 5000);
  };
  const end = () => {
    if (over) return;
    stop();
    tell({ kind: In.Closed, id, data: new ArrayBuffer(0) });
  };

  /** Not known yet to be on their way. */
  let going = 0;
  const drained = () => {
    const gone = going - channel.bufferedAmount;
    channel.bufferedAmountLowThreshold = channel.bufferedAmount >> 1;
    if (gone <= 0 || over) return;
    going -= gone;
    tell({ kind: In.Sent, id, data: sent(gone) });
  };
  channel.onbufferedamountlow = drained;
  channel.onopen = async () => {
    const relayed = await throughRelay(pc).catch(() => false);
    if (!over) tell({ kind: In.Opened, id, data: new Uint8Array([Number(relayed)]).buffer });
  };
  channel.onmessage = ({ data }) => {
    if (over) return;
    if (data instanceof ArrayBuffer) tell({ kind: In.Binary, id, data });
    else end();
  };
  channel.onclose = end;
  channel.onerror = end;
  pc.ondatachannel = end;
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === 'failed' || pc.connectionState === 'closed') end();
  };

  const answer = async (asked: Asked): Promise<string | null> => {
    if ('answered' in asked) await pc.setRemoteDescription({ type: 'answer', sdp: asked.answered });
    else if ('candidate' in asked) await pc.addIceCandidate(asked.candidate);
    else {
      if (asked.describe !== null) await pc.setRemoteDescription({ type: 'offer', sdp: asked.describe });
      await pc.setLocalDescription();
      await gathered(pc, gather);
      // It has all that was found so far. The rest is told when it's found.
      pc.onicecandidate = ({ candidate }) => {
        if (candidate?.candidate && !over) tell({ kind: In.Text, id, data: encode(JSON.stringify(candidate)) });
      };
      return pc.localDescription!.sdp;
    }
    return null;
  };

  return {
    stop,
    hear(m) {
      if (over) return;
      if (m.kind === Out.Close) stop();
      else if (m.kind === Out.Ask) {
        void answer(JSON.parse(decode(m.data)))
          .then((ok) => ({ ok }), (e) => ({ error: String(e) }))
          .then((said) => over || tell({ kind: In.Answer, id, data: encode(JSON.stringify(said)) }));
      } else {
        try {
          going += m.data.byteLength;
          channel.send(m.data);
          drained();
        } catch {
          end();
        }
      }
    },
  };
}

async function gathered(pc: RTCPeerConnection, within: number) {
  await new Promise<void>((resolve) => {
    const look = () => pc.iceGatheringState === 'complete' && resolve();
    pc.onicegatheringstatechange = look;
    setTimeout(resolve, within);
    look();
  });
}

async function throughRelay(pc: RTCPeerConnection): Promise<boolean> {
  const stats = new Map((await pc.getStats()) as unknown as Map<string, Record<string, string>>);
  const pairs = [...stats.values()]
    .filter((s) => s.type === 'transport')
    .map((s) => stats.get(s.selectedCandidatePairId));
  return pairs.some((pair) =>
    [pair?.localCandidateId, pair?.remoteCandidateId].some((c) => stats.get(c ?? '')?.candidateType === 'relay'),
  );
}
