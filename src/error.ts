import { errnoName } from './kernel/errno.ts';

/** What the library throws. `code` is for programs, `message` for people. */
export class LinuxError extends Error {
  override readonly name = 'LinuxError';
  /** An error name of Linux like "ENOENT", or one of the library like "IMAGE_NOT_FOUND". */
  readonly code: string;
  constructor(code: string, message: string, cause?: unknown) {
    super(message, cause === undefined ? undefined : { cause });
    this.code = code;
    // V8 keeps the receivers of a lazy stack trace alive. A saved startup
    // error could otherwise retain the entire kernel after shutdown.
    void this.stack;
  }
}

const TEXT: Record<string, string> = {
  EPERM: 'operation not permitted', ENOENT: 'no such file or directory', EIO: 'input/output error', E2BIG: 'argument list too long',
  ENOEXEC: 'exec format error', EACCES: 'permission denied', EEXIST: 'file exists', EXDEV: 'on another filesystem', ENOTDIR: 'not a directory',
  EISDIR: 'is a directory', EINVAL: 'invalid argument', EMFILE: 'too many open files', EFBIG: 'file too large', ENOSPC: 'no space left on device',
  EROFS: 'read-only file system', ENOMEM: 'cannot allocate memory', EBUSY: 'device or resource busy', ENOTEMPTY: 'directory not empty',
  ELOOP: 'too many levels of symbolic links', ENAMETOOLONG: 'file name too long', EPIPE: 'broken pipe', EADDRINUSE: 'address already in use',
  ECONNREFUSED: 'connection refused', ENODEV: 'no such device', ELIBBAD: 'accessing a corrupted shared library', ETXTBSY: 'text file busy',
};

/** The error for an error number of the kernel. */
export function kernelError(errno: number, what: string): LinuxError {
  const name = errnoName(errno);
  const hint = name === 'ENOEXEC' ? ' (programs have to be for riscv64)' : '';
  return new LinuxError(name, `${what}: ${TEXT[name] ?? name}${hint}`);
}
