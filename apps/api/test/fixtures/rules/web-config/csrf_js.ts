// Wave-5: Nest / Fastify style CSRF off switch (missing Express middleware is still not matchable).

export const nestOpts = {
  // ruleid: aise.generic.config.csrf-disabled
  csrf: false,
};

export const okBearerApi = {
  // ok: aise.generic.config.csrf-disabled
  csrf: true,
};
