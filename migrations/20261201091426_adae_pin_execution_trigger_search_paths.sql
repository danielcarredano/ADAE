-- Pin trigger helper search paths to prevent role-controlled schema shadowing.
ALTER FUNCTION public.ada_guard_execution_attempt_transition()
  SET search_path TO pg_catalog, public, pg_temp;
ALTER FUNCTION public.ada_guard_execution_context_immutable()
  SET search_path TO pg_catalog, public, pg_temp;
