# Copyright 2023-2025 Neuron Grid
# Licensed under the Apache License, Version 2.0.
# See the LICENSE file for full details.

# error messages
error_invalid_input = "Invalid input.
 Please enter y or n."
error_invalid_number = "Please enter a valid number."
error_password_too_short = "Password length must be between 15 and 1024 characters."
error_invalid_charset = "Error: The selected character set or password policy is invalid."
error_user_input = "Failed to read input."
error_invalid_request = "Interaction cancelled or invalid input."
error_parse = "Failed to parse."
read_error = "Read error"
error_bundle_load = "Could not load translation package."
error_generation = "Error generating password."
error_io = "Input/output failed."
error_rng = "Random generation failed."
error_strength_evaluation = "Password strength evaluation failed."
error_invalid_timeout = "Invalid timeout value."
error_entropy = "Failed to gather entropy from the operating system."
error_input_retry = "Failed to read input (attempt { $attempt }/{ $maxAttempts })."
warning_weak_target_score = "Warning: very weak target score { $score } requested (0/1)"

# Questions and prompts
error_no_charset_selected  = "Error: No character set selected.
 Specify at least one of --numbers (-n), --uppercase (-u), --lowercase (-w), --symbols (-s), or --all.
 In non-interactive mode (--no-prompt), these flags are required."
question_change_special_chars = "Change the special characters used?"
question_enter_special_chars = "Enter special characters to use. (e.g. !@#|$)"
question_lowercase = "Include lowercase letters?"
question_numbers = "Include numbers?"
question_password_length = "Please enter a password length.
 Choose between 15 and 1024 characters."
question_special_chars = "Include special characters?"
question_uppercase = "Include uppercase letters?"

# default messages
default_special_chars_message = "The special characters used by default are: { $specialChars }"

# Other messages
generated_password = "Password Generation Result"

# New messages for time-budgeted strength search
warning_empty_special_chars = "Empty input received, using default special characters."
warning_best_effort_used = "Warning: Could not reach target score { $targetScore } within { $budgetMs } ms. Using best candidate: score { $bestScore } (estimated guesses: { $entropyBits } bits)."
error_target_unmet_strict = "Error: Could not reach target score { $targetScore } within { $budgetMs } ms."
error_infeasible_charset = "Error: The selected character set cannot produce a password of the requested length within the byte-length limit ({ $detail })."
info_strength_line = "Strength: { $score }/4 (estimated guesses: { $entropyBits } bits)"
info_strength_line_evaluated = "Strength: { $score }/4 (estimated guesses: { $entropyBits } bits; evaluated { $evaluatedChars } of { $totalChars } characters)"
