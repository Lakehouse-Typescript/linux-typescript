/** Connection states, with the numbers that /proc/net/tcp and TCP_INFO show. */
export const ESTABLISHED = 1;
export const SYN_SENT = 2;
export const SYN_RECV = 3;
export const FIN_WAIT1 = 4;
export const FIN_WAIT2 = 5;
export const TIME_WAIT = 6;
export const CLOSE = 7;
export const CLOSE_WAIT = 8;
export const LAST_ACK = 9;
export const LISTEN = 10;
export const CLOSING = 11;

const SENDING = (1 << ESTABLISHED) | (1 << CLOSE_WAIT);
/** Whether programs may still write. */
export const maySend = (state: number): boolean => ((1 << state) & SENDING) !== 0;
