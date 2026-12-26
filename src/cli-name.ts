const invokedName = process.argv[1]?.split(/[\\/]/).pop();
export const cliName = invokedName === 'linux-ts' || invokedName === 'linux-typescript'
  ? invokedName
  : 'linux';
