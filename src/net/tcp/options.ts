/** Options of level IPPROTO_TCP, see tcp(7). */
import type { TaskContext } from '../../kernel/context.ts';
import { EINVAL, ENOENT, ENOPROTOOPT, EOPNOTSUPP, EPERM, fail } from '../../kernel/errno.ts';
import { fromBytes, toBytes } from '../../lib/bytes.ts';
import { StructWriter } from '../../lib/struct.ts';
import * as C from '../constants.ts';
import { netAdmin } from '../sockopt.ts';
import type { OptionInput, OptionValue } from '../sockopt.ts';
import { CONGESTION_NAMES, makeCongestion } from './congestion.ts';
import type { Conn } from './conn.ts';
import { pushOut, sendAck } from './send.ts';
import type { TcpSocket } from './socket.ts';
import { CLOSE, LISTEN, maySend } from './states.ts';

const TCP_RTO_MAX_MS = 44;
// Known, but only for what is not supported.
const MD5SIG = 14;
const REPAIR_QUEUE = 20;
const QUEUE_SEQ = 21;
const REPAIR_OPTIONS = 22;
const REPAIR_WINDOW = 29;
const MD5SIG_EXT = 32;

function between(v: number, low: number, high: number): number {
  return v < low || v > high ? fail(EINVAL) : v;
}

/** TCP_DEFER_ACCEPT is kept as a number of SYN-ACK retransmissions, which take 1, 3, 7, ... seconds and later 2 minutes each. */
function wholePeriods(seconds: number): number {
  if (seconds <= 0) return 0;
  let total = 1;
  for (let n = 1; total < seconds && n < 255; n++) total += Math.min(total + 1, 120);
  return total;
}

export function setTcpOption(task: TaskContext, s: TcpSocket, level: number, name: number, value: OptionInput): void {
  if (level !== C.SOL_TCP) fail(ENOPROTOOPT);
  if (name === C.TCP_CONGESTION) {
    if (value.length < 1) fail(EINVAL);
    const wanted = fromBytes(value.bytes(15)).split('\0')[0]!;
    if (!CONGESTION_NAMES.includes(wanted)) fail(ENOENT);
    s.congestion = wanted;
    if (s.conn) s.conn.congestion = makeCongestion(wanted);
    return;
  }
  if (name === C.TCP_ULP) return fail(value.length < 1 ? EINVAL : ENOENT);
  if (name === C.TCP_FASTOPEN_KEY) {
    if (value.length !== 16 && value.length !== 32) fail(EINVAL);
    s.fastOpenKey = value.bytes().slice();
    return;
  }
  const v = value.int();
  const { conn } = s;
  switch (name) {
    case C.TCP_NODELAY:
      s.noDelay = v !== 0;
      if (s.noDelay && conn) {
        conn.more = false;
        pushOut(conn);
      }
      break;
    case C.TCP_CORK:
      s.cork = v !== 0;
      if (!s.cork && conn) {
        conn.more = false;
        pushOut(conn, true);
      }
      break;
    case C.TCP_MAXSEG:
      if (v !== 0) between(v, 88, 32767);
      s.maxSegment = v;
      break;
    case C.TCP_KEEPIDLE:
      s.keepIdle = between(v, 1, 32767) * 1e9;
      if (s.keepAlive) conn?.startKeepAlive();
      break;
    case C.TCP_KEEPINTVL:
      s.keepInterval = between(v, 1, 32767) * 1e9;
      break;
    case C.TCP_KEEPCNT:
      s.keepCount = between(v, 1, 127);
      break;
    case C.TCP_SYNCNT:
      s.synRetries = between(v, 1, 127);
      break;
    case C.TCP_LINGER2:
      s.finWait2 = v < 0 ? -1 : Math.min(v, 120);
      break;
    case C.TCP_DEFER_ACCEPT:
      s.deferAccept = wholePeriods(v);
      break;
    case C.TCP_WINDOW_CLAMP:
      if (v === 0) {
        if (s.state !== CLOSE) fail(EINVAL);
        s.windowClamp = 0;
      } else s.windowClamp = v < 0 ? 1152 : Math.max(v, 1152);
      break;
    case C.TCP_QUICKACK:
      s.quickAck = v !== 0;
      if (conn) {
        conn.interactive = !s.quickAck;
        if (s.quickAck && conn.in.next > conn.acked && maySend(conn.state)) sendAck(conn);
      }
      break;
    case C.TCP_USER_TIMEOUT:
      s.userTimeout = v < 0 ? fail(EINVAL) : v;
      break;
    case C.TCP_NOTSENT_LOWAT:
      s.unsentLowWater = v >>> 0;
      break;
    case C.TCP_THIN_LINEAR_TIMEOUTS:
      s.thinLinear = between(v, 0, 1) !== 0;
      break;
    case C.TCP_THIN_DUPACK:
      between(v, 0, 1);
      break;
    case C.TCP_SAVE_SYN:
      s.saveSyn = between(v, 0, 2);
      break;
    case C.TCP_FASTOPEN:
      if (v < 0 || (s.state !== CLOSE && s.state !== LISTEN)) fail(EINVAL);
      s.fastOpen = Math.min(v, s.ns.sysctl.somaxconn);
      break;
    case C.TCP_FASTOPEN_CONNECT:
      between(v, 0, 1);
      if (s.state !== CLOSE) fail(EINVAL);
      s.fastOpenConnect = v !== 0;
      break;
    case C.TCP_FASTOPEN_NO_COOKIE:
      s.fastOpenNoCookie = between(v, 0, 1) !== 0;
      break;
    case C.TCP_INQ:
      s.reportQueue = between(v, 0, 1) !== 0;
      break;
    case C.TCP_TX_DELAY:
      s.txDelay = v < 0 ? fail(EINVAL) : v;
      break;
    case C.TCP_REPAIR:
      // Freezing connections for CRIU is not supported. Leaving that mode is.
      if (!netAdmin(task, s)) fail(EPERM);
      if (between(v, -1, 1) === 1) fail(EPERM);
      break;
    case C.TCP_TIMESTAMP:
    case REPAIR_QUEUE:
    case REPAIR_WINDOW:
      return fail(EPERM);
    case TCP_RTO_MAX_MS:
      // In the steps of the clock.
      s.longestRto = Math.ceil(between(v, 1000, 120000) / 4) * 4;
      break;
    case REPAIR_OPTIONS:
    case QUEUE_SEQ:
    case MD5SIG:
    case MD5SIG_EXT:
      return fail(EINVAL);
    default:
      fail(ENOPROTOOPT);
  }
}

const name16 = (text: string): Uint8Array => {
  const b = new Uint8Array(16);
  b.set(toBytes(text));
  return b;
};

export function getTcpOption(_task: TaskContext, s: TcpSocket, level: number, name: number, length: number): OptionValue {
  if (level !== C.SOL_TCP) fail(s.family === C.AF_INET ? EOPNOTSUPP : ENOPROTOOPT);
  const { conn } = s;
  const { sysctl } = s.ns;
  switch (name) {
    case C.TCP_NODELAY: return s.noDelay ? 1 : 0;
    case C.TCP_CORK: return s.cork ? 1 : 0;
    case C.TCP_MAXSEG:
      if (conn && conn.state !== CLOSE && !conn.handshaking) return conn.mss;
      return s.maxSegment || 536;
    case C.TCP_KEEPIDLE: return s.keepIdle / 1e9;
    case C.TCP_KEEPINTVL: return s.keepInterval / 1e9;
    case C.TCP_KEEPCNT: return s.keepCount;
    case C.TCP_SYNCNT: return s.synRetries || sysctl.tcp_syn_retries;
    case C.TCP_LINGER2: return s.finWait2 || sysctl.tcp_fin_timeout;
    case C.TCP_DEFER_ACCEPT: return s.deferAccept;
    case C.TCP_WINDOW_CLAMP: return s.windowClamp || (conn ? conn.windowLimit : 0);
    case C.TCP_INFO: return tcpInfo(s);
    case C.TCP_QUICKACK: return (s.quickAck || (conn ? !conn.interactive : s.quickAck === null)) ? 1 : 0;
    case C.TCP_CONGESTION: return name16(s.congestion);
    case C.TCP_USER_TIMEOUT: return s.userTimeout;
    case C.TCP_NOTSENT_LOWAT: return s.unsentLowWater | 0;
    case C.TCP_THIN_LINEAR_TIMEOUTS: return s.thinLinear ? 1 : 0;
    case C.TCP_THIN_DUPACK: return 0;
    case C.TCP_SAVE_SYN: return s.saveSyn;
    case C.TCP_SAVED_SYN: {
      const syn = conn?.savedSyn;
      if (!syn) return new Uint8Array(0);
      if (length < syn.length) return fail(EINVAL);
      conn.savedSyn = null;
      return syn;
    }
    case C.TCP_FASTOPEN: return s.fastOpen;
    case C.TCP_FASTOPEN_CONNECT: return s.fastOpenConnect ? 1 : 0;
    case C.TCP_FASTOPEN_NO_COOKIE: return s.fastOpenNoCookie ? 1 : 0;
    case C.TCP_FASTOPEN_KEY: return s.fastOpenKey;
    case C.TCP_ULP: return new Uint8Array(0);
    case C.TCP_INQ: return s.reportQueue ? 1 : 0;
    case C.TCP_TX_DELAY: return s.txDelay;
    case C.TCP_REPAIR: return 0;
    case C.TCP_TIMESTAMP: return conn ? conn.stamp() | 0 : Math.floor(s.ns.kernel.now() / 1e6) | 0;
    case C.TCP_CC_INFO: return new Uint8Array(0);
    case C.TCP_IS_MPTCP: return 0;
    case TCP_RTO_MAX_MS: return s.longestRto;
    case REPAIR_QUEUE:
    case QUEUE_SEQ:
    case REPAIR_WINDOW:
    case C.TCP_ZEROCOPY_RECEIVE: return fail(EINVAL);
    default: return fail(ENOPROTOOPT);
  }
}

const micros = (ns: number): number => (ns === Infinity ? 0xffffffff : Math.min(0xffffffff, Math.round(ns / 1e3)));
const milliseconds = (ns: number): number => Math.max(0, Math.min(0xffffffff, Math.floor(ns / 1e6)));

/** struct tcp_info. Also the INET_DIAG_INFO attribute of `ss`. */
export function tcpInfo(s: TcpSocket, conn: Conn | null = s.conn): Uint8Array {
  const w = new StructWriter(248);
  w.u8(conn && conn.sock !== s ? conn.state : s.state);
  if (!conn) {
    if (s.listening) {
      // For a listener these two are the length of the accept queue and its limit.
      w.at(24).u32(s.ready.length).u32(s.backlog);
    }
    w.at(80).u32(10);
    return w.bytes;
  }
  const { ack } = conn;
  const now = conn.now();
  const mostSegments = 0x7fffffff;
  w.u8(ack.shownPhase).u8(Math.min(255, ack.timeouts)).u8(Math.min(255, ack.probes)).u8(ack.backoff);
  w.u8((conn.timeOn ? 1 : 0) | (conn.sackOn ? 2 : 0) | (conn.scaleOn ? 4 : 0) | (conn.ecnOn ? 8 : 0) | (conn.ecnSeen ? 16 : 0));
  w.u8(conn.sendScale | (conn.receiveScale << 4)).u8(ack.limited ? 0 : 1);
  w.u32(micros(ack.rto())).u32(40000).u32(conn.mss).u32(conn.receiveMss);
  w.u32(ack.sentPackets).u32(ack.sackedPackets).u32(ack.lostPackets).u32(ack.resentPackets).u32(0);
  w.u32(conn.lastSent ? milliseconds(now - conn.lastSent) : milliseconds(now)).u32(0);
  w.u32(milliseconds(now - (conn.lastData > 0 ? conn.lastData : conn.created))).u32(milliseconds(now - conn.lastReceived));
  w.u32(conn.path.mtu).u32(conn.windowLimit).u32(micros(ack.srtt)).u32(micros(ack.rttvar));
  w.u32(ack.ssthresh === Infinity ? mostSegments : ack.ssthresh).u32(ack.cwnd);
  w.u32(s.ns.routes.advertisedMss(conn.path, conn.v6 ? 60 : 40) - (conn.timeOn ? 12 : 0)).u32(ack.reordering);
  w.u32(micros(ack.srtt)).u32(conn.windowLimit).u32(ack.retransmissions);
  // No pacing here: this is the speed that the congestion window allows.
  w.at(104).u64(ack.srtt > 0 ? Math.round((ack.cwnd * conn.mss * 2e9) / ack.srtt) : 0);
  w.u64(s.maxPacingRate < 0n ? 0xffffffffffffffffn : s.maxPacingRate);
  w.u64(Math.max(0, conn.out.una - conn.iss)).u64(conn.bytesReceived).u32(conn.segmentsOut).u32(conn.segmentsIn);
  w.u32(conn.out.unsentBytes).u32(micros(ack.minRtt)).u32(conn.dataIn).u32(conn.dataOut).u64(Math.round(ack.rate));
  w.u64(Math.round((now - conn.created) / 1e3)).u64(0).u64(0);
  w.u32(ack.delivered + 1).u32(0).u64(conn.bytesSent).u64(ack.bytesResent).u32(ack.dsacks).u32(0);
  w.u32(0).u32(conn.window).u32(Math.max(0, conn.edge - conn.in.next));
  return w.bytes;
}
