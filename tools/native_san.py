# PlatformIO-Skript fuer [env:native]: Sanitizer auch beim Linken (build_flags gehen nur an den Compiler).
Import("env")  # noqa: F821
env.Append(LINKFLAGS=["-fsanitize=address,undefined"])  # noqa: F821
