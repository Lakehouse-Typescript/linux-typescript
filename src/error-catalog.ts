import { LinuxError } from './error.ts';

export { LinuxError } from './error.ts';

/** Match LinuxError and optionally narrow its code. */
export function isLinuxError<Code extends LinuxError['code']>(
  error: unknown, code: Code, ...others: Code[]
): error is LinuxError & { readonly code: Code };
export function isLinuxError(
  error: unknown, ...codes: LinuxError['code'][]
): error is LinuxError;
export function isLinuxError(
  error: unknown, ...codes: LinuxError['code'][]
): error is LinuxError {
  return error instanceof LinuxError &&
    (codes.length === 0 || codes.includes(error.code));
}
