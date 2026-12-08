// Ambient type declarations for local editors using the standard TypeScript server.
// Supabase Edge Functions execute natively on the Deno runtime.

declare namespace Deno {
  namespace env {
    function get(key: string): string | undefined;
  }
  function serve(handler: (req: Request) => Response | Promise<Response>): void;
}

declare module "https://esm.sh/@supabase/supabase-js@2" {
  export function createClient(
    supabaseUrl: string,
    supabaseKey: string,
    options?: Record<string, unknown>,
  ): {
    from(table: string): any;
  };
}
