require "io/console"
require "securerandom"

class PasswordChecker
  COMMON_PASSWORDS = %w[
    password password1 123456 123456789 12345678 12345 1234567 1234567890
    qwerty qwerty123 abc123 letmein admin welcome iloveyou monkey dragon
    football sunshine master login princess passw0rd shadow ashley
  ].freeze

  COMMON_WORDS = %w[
    password admin welcome letmein qwerty love secret dragon monkey football
    sunshine princess master shadow login user test hello iloveyou
  ].freeze

  SEQUENCES = %w[abcdefghijklmnopqrstuvwxyz 0123456789 qwertyuiop asdfghjkl zxcvbnm].freeze

  def initialize(password)
    @password = password.to_s
  end

  def analyze
    characters = @password.each_char.to_a
    pool_size = character_pool_size(characters)
    raw_entropy = characters.length * Math.log2([pool_size, 1].max)
    estimated_entropy = [[raw_entropy - pattern_penalty, 0].max, 128].min
    score = strength_score(characters.length, estimated_entropy)

    {
      length: characters.length,
      unique_characters: characters.uniq.length,
      pool_size: pool_size,
      character_groups: character_groups(characters),
      raw_entropy: raw_entropy,
      estimated_entropy: estimated_entropy,
      score: score,
      rating: rating_for(score),
      findings: findings(characters),
      recommendations: recommendations(characters, estimated_entropy)
    }
  end

  private

  def character_groups(characters)
    {
      "Lowercase letters" => characters.count { |character| character.match?(/[a-z]/) },
      "Uppercase letters" => characters.count { |character| character.match?(/[A-Z]/) },
      "Numbers" => characters.count { |character| character.match?(/[0-9]/) },
      "Symbols and spaces" => characters.count { |character| !character.match?(/[[:alpha:]0-9]/) },
      "Other letters" => characters.count { |character| character.match?(/[[:alpha:]]/) && !character.match?(/[A-Za-z]/) }
    }
  end

  def character_pool_size(characters)
    groups = character_groups(characters)
    pool = 0
    pool += 26 if groups["Lowercase letters"].positive?
    pool += 26 if groups["Uppercase letters"].positive?
    pool += 10 if groups["Numbers"].positive?
    pool += 32 if groups["Symbols and spaces"].positive?
    pool += 100 if groups["Other letters"].positive?
    pool
  end

  def pattern_penalty
    text = @password.downcase
    penalty = 0.0
    penalty += 35 if COMMON_PASSWORDS.include?(text)
    penalty += 8 if text.match?(/(.)\1{2,}/)
    penalty += 10 if text.match?(/\A\d+\z/)
    penalty += 8 if text.match?(/\A[a-z]+\z/) && text.length < 12
    penalty += 8 if text.match?(/\A[a-z]+\d+\z/) || text.match?(/\A\d+[a-z]+\z/)
    penalty += 8 if text.match?(/(?:19|20)\d{2}/)
    penalty += 10 if contains_sequence?(text)
    penalty += 8 if COMMON_WORDS.any? { |word| text.include?(word) }
    penalty += 5 if text.match?(/\A(.{1,4})\1+\z/)
    penalty
  end

  def contains_sequence?(text)
    SEQUENCES.any? do |sequence|
      (0..sequence.length - 3).any? do |index|
        fragment = sequence[index, 3]
        text.include?(fragment) || text.include?(fragment.reverse)
      end
    end
  end

  def strength_score(length, entropy)
    base_score = (entropy * 1.25).round
    length_bonus = [length - 12, 0].max * 2
    [[base_score + length_bonus, 100].min, 0].max
  end

  def rating_for(score)
    case score
    when 0..19 then "Very Weak"
    when 20..39 then "Weak"
    when 40..59 then "Fair"
    when 60..79 then "Good"
    else "Strong"
    end
  end

  def findings(characters)
    text = @password.downcase
    items = []
    items << "This matches an entry in the built-in common-password list." if COMMON_PASSWORDS.include?(text)
    items << "A character is repeated three or more times in a row." if text.match?(/(.)\1{2,}/)
    items << "The password contains digits only." if text.match?(/\A\d+\z/)
    items << "The password contains lowercase letters only." if text.match?(/\A[a-z]+\z/)
    items << "A short keyboard or alphabetical sequence was detected." if contains_sequence?(text)
    items << "A common word or password phrase appears in the password." if COMMON_WORDS.any? { |word| text.include?(word) }
    items << "A year-like number was detected." if text.match?(/(?:19|20)\d{2}/)
    items << "Only one character group is present." if character_pool_size(characters) <= 26
    items << "The password is shorter than 12 characters." if characters.length < 12
    items << "Passwords shorter than 16 characters may be vulnerable to fast offline guessing." if characters.length < 16
    items
  end

  def recommendations(characters, entropy)
    items = []
    items << "Aim for at least 16 characters; use 20 or more for especially important accounts." if characters.length < 16
    items << "Consider a long passphrase made from several random, unrelated words." if entropy < 60
    items << "Avoid names, dates, familiar phrases, and predictable character substitutions." if findings(characters).any? { |item| item.match?(/common|word|year/i) }
    items << "Replace repeated characters and adjacent keyboard or alphabetical sequences." if contains_sequence?(@password.downcase) || @password.match?(/(.)\1{2,}/)
    items << "Use a different password for every account and store them in a password manager."
    items << "Enable two-step verification wherever it is available."
    items.uniq
  end
end

def format_duration(seconds)
  return "Less than one second" if seconds < 1
  return "#{seconds.round(1)} seconds" if seconds < 60
  return "#{(seconds / 60).round(1)} minutes" if seconds < 3_600
  return "#{(seconds / 3_600).round(1)} hours" if seconds < 86_400
  return "#{(seconds / 86_400).round(1)} days" if seconds < 31_557_600
  return "#{(seconds / 31_557_600).round(1)} years" if seconds < 31_557_600_000
  "#{(seconds / 31_557_600_000).round(1)} thousand years"
end

def colorize(text, code)
  STDOUT.tty? ? "\e[#{code}m#{text}\e[0m" : text
end

def print_section(title)
  puts "\n#{colorize(title, "1;36")}"
  puts "#{"─" * 58}"
end

def print_report(password)
  result = PasswordChecker.new(password).analyze
  average_guesses = (2.0**result[:estimated_entropy]) / 2
  rates = [
    ["Rate-limited online guessing", 1_000],
    ["Fast offline guessing", 1_000_000_000],
    ["Very fast offline guessing", 1_000_000_000_000]
  ]

  puts ""
  puts colorize("╭────────────────────────────────────────────────────────╮", "1;36")
  puts colorize("│                 PASSWORD CHECKER REPORT                │", "1;36")
  puts colorize("╰────────────────────────────────────────────────────────╯", "1;36")
  puts "The password itself is never displayed."

  print_section("STRENGTH SUMMARY")
  rating_color = result[:score] >= 80 ? "1;32" : result[:score] >= 60 ? "1;33" : "1;31"
  puts "  Overall rating       #{colorize(result[:rating], rating_color)}"
  puts "  Strength score       #{result[:score]}/100"
  puts "  Password length      #{result[:length]} characters"
  puts "  Unique characters    #{result[:unique_characters]}"
  puts "  Estimated entropy    #{format("%.1f", result[:estimated_entropy])} bits"

  print_section("CHARACTER BREAKDOWN")
  result[:character_groups].each do |group, count|
    next if count.zero?
    bar = "■" * [count, 24].min
    puts "  #{group.ljust(22)} #{count.to_s.rjust(3)}  #{colorize(bar, "36")}"
  end
  puts "  Estimated character pool: #{result[:pool_size]} possible characters"

  print_section("ESTIMATED AVERAGE GUESSING TIME")
  rates.each do |label, guesses_per_second|
    duration = format_duration(average_guesses / guesses_per_second)
    puts "  #{label.ljust(32)} #{duration}"
  end

  print_section("FINDINGS")
  if result[:findings].empty?
    puts "  No basic weakness patterns were detected."
  else
    result[:findings].each { |finding| puts "  • #{finding}" }
  end

  print_section("RECOMMENDATIONS")
  result[:recommendations].each_with_index do |recommendation, index|
    puts "  #{index + 1}. #{recommendation}"
  end

  print_section("HOW TO READ THESE ESTIMATES")
  puts "  Estimates use a simplified character-pool model, apply heuristic"
  puts "  penalties for recognizable patterns, and assume an average search"
  puts "  checks half of the candidate space. Actual attack times vary with"
  puts "  password hashing, hardware, rate limits, and data breaches."
  puts "  This tool does not attempt logins or check breach databases."
  puts "\n  Privacy: your password is processed locally in memory and is not"
  puts "  printed, stored, or sent over a network."
end

def print_help
  puts <<~HELP
    Password Checker with Ruby

    Usage:
      ruby password_checker.rb             Start the hidden-input checker
      ruby password_checker.rb --help      Show this help message

    The password is entered without displaying keystrokes. The checker
    estimates strength locally and never attempts to crack the password.
  HELP
end

if ARGV.include?("--help") || ARGV.include?("-h")
  print_help
elsif ARGV.empty?
  print "Enter a password to check (input is hidden): "
  password = STDIN.noecho(&:gets)&.chomp
  puts
  if password.nil? || password.empty?
    warn "Error: password cannot be empty."
    exit 1
  end
  print_report(password)
else
  warn "For privacy, passwords are not accepted as command-line arguments. Run without arguments and use the hidden prompt."
  exit 2
end
