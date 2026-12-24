import { ImageStore } from '../../src/node.ts';

/** Is there an Alpine to run, from the cache or from Docker Hub? */
export async function online(): Promise<boolean> {
  try {
    await new ImageStore().get('alpine');
    return true;
  } catch {
    return false;
  }
}
