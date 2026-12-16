use super::*;

#[test]
fn test_print_help_runs_without_logger() {
    HelpPrinter::print_help();
}

#[test]
fn test_print_help_is_idempotent() {
    HelpPrinter::print_help();
    HelpPrinter::print_help();
}
