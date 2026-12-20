"""The ``agentsec`` subcommands, one module per command family.

Contract: ``agentsec.cli`` imports every module in this package whose name does not start with
``_`` and calls its ``register(sub)``, where ``sub`` is the subparsers object of the top-level
parser. ``register`` adds the module's subcommand(s), each with ``set_defaults(func=handler)``;
a handler takes the parsed ``argparse.Namespace`` and returns the exit code.

Modules are registered in ``(ORDER, name)`` order, which is the order ``agentsec --help`` lists
them in. ``ORDER`` is an optional module-level int (default 1000, so a module without one comes
after the built-in ones, by name).

Keep heavy imports inside the handlers so ``agentsec --help`` stays fast.
"""
