/** Values behind /proc/sys that the kernel acts on. */
export class Settings {
  protectedSymlinks = true;
  protectedHardlinks = true;
  protectedFifos = 1;
  protectedRegular = 1;
  overcommitMemory = 0;
  overcommitRatio = 50;
  /** Everybody may hold up system calls with userfaultfd(2). */
  unprivilegedUserfaultfd = 0;
  overcommitKbytes = 0;
  /** With 0, pages only go to swap when there is no other way. */
  swappiness = 60;
  maxMapCount = 65530;
  mmapMinAddr = 65536;
  randomizeVaSpace = 2;
  /** /proc/sys/fs/file-max, nr_open */
  fileMax = 0x7fffffffffffffffn;
  nrOpen = 1048576;
  corePattern = 'core';
  corePipeLimit = 0;
  coreUsesPid = 0;
  suidDumpable = 0;
  panic = 0;
  threadsMax = 32768;
  unprivilegedUsernsClone = 1;
  /** 0: everybody may load socket filters. 1 cannot be changed any more. */
  unprivilegedBpfDisabled = 2;
  maxUserNamespaces = 32768;
  maxUserWatches = 65536;
  maxUserInstances = 128;
  maxQueuedEvents = 16384;
  fanotifyQueuedEvents = 16384;
  fanotifyUserGroups = 128;
  /** Set at boot, from the size of the memory. */
  fanotifyUserMarks = 8192;
  schedRtRuntime = 950000;
  schedRtPeriod = 1000000;
  schedRrTimeslice = 100;
  dirtyExpireCentisecs = 3000;
  dirtyWritebackCentisecs = 500;
  leaseBreakTime = 45;
  printk = [4, 4, 1, 7];
  /** Free space in percent where process accounting goes on and where it pauses, and the seconds between two looks. */
  acct = [4, 2, 30];
  sysctlWritesStrict = 1;
  dmesgRestrict = 0;
  panicOnOops = 0;
  kptrRestrict = 0;
  perfEventParanoid = 2;
  aioMaxNr = 65536;
  /** 0: everybody may use io_uring, 1: only a group and administrators, 2: nobody. */
  ioUringDisabled = 0;
  ioUringGroup = -1;
  keysGcDelay = 300;
  keysMaxBytes = 20000;
  keysMax = 200;
  keysPersistentExpiry = 259200;
  keysRootMaxBytes = 25000000;
  keysRootMax = 1000000;
  ptraceScope = 0;
}
