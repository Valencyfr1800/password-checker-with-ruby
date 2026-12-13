# Password Checker with Ruby

A small command-line tool that estimates password strength without attempting to crack the password. It reviews length and character variety, flags several common patterns, assigns a score, estimates average brute-force search time at three example guessing rates, and offers practical improvement tips.

## Requirements

- Ruby 3.0 or later

The checker uses only Ruby's standard library; no gems are required.

## Run

From the repository directory, start the interactive checker:

```sh
ruby password_checker.rb
```

Type a password when prompted. The terminal input is hidden while you type.

You can also pass a password as an argument:

```sh
ruby password_checker.rb 'Example password'
```

Be aware that command-line arguments can be saved in your shell history. Use the hidden interactive prompt for better privacy.

## What it reports

- A strength score from 0 to 100 and a descriptive grade
- Password length and estimated effective entropy
- Estimated average search time at 1,000, 1 billion, and 1 trillion guesses per second
- Findings for common passwords, repeated characters, sequences, dictionary terms, and year-like values
- Suggestions such as using a longer unique passphrase and enabling two-step verification

## How estimates work

The time estimate uses a simplified character-set search-space model, applies heuristic reductions for recognizable patterns, and assumes an average search examines half the candidate space. The three guessing rates are examples for comparison, not predictions of a specific attack. Real results depend on the password hashing algorithm, rate limits, attacker hardware, and whether the password has appeared in a data breach. This tool does not check breach databases.

The score and entropy are educational estimates, not a security guarantee. A long, unique password generated and stored by a password manager is generally a better choice than a predictable variation of a familiar phrase.

## Privacy

The password is processed locally in memory. This program does not print the password, save it to a file, or send it over a network. Avoid using a real password as a command-line argument because your shell may retain command history.

## License

No license has been specified yet. Contact the repository owner before reusing or redistributing this project.
