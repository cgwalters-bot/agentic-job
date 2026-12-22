use regex::Regex;

/// A value of a GitHub Actions expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    Null,
    Bool(bool),
    Text(String),
}

impl Expr {
    pub fn text(value: &str) -> Self {
        Self::Text(value.to_owned())
    }

    pub fn truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(value) => *value,
            Self::Text(text) => !text.is_empty(),
        }
    }

    /// The string GitHub makes of it for an output or an input.
    pub fn render(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(value) => value.to_string(),
            Self::Text(text) => text.clone(),
        }
    }
}

/// Evaluates `expression`, of literals, context paths, `!`, `==`, `!=`,
/// `&&`, `||` and parentheses, with each path's value from `context`
/// (null if it is not there). The fixture provides already-decoded
/// paths such as `fromJSON(inputs.check).outputs.verdict` as context keys.
/// As GitHub's do, strings compare without
/// regard to case, and `&&` and `||` yield an operand. Null equals only
/// null and the empty string, and other values of different types are
/// unequal: GitHub compares those as numbers, which comes to the same for
/// the booleans and non-numeric strings compared here.
pub fn evaluate(expression: &str, context: &[(&str, Expr)]) -> Expr {
    let token = Regex::new(
        r"^\s*('[^']*'|[!=]=|&&|\|\||[!()]|(?:fromJSON\(\s*inputs\.[\w-]+\s*\)\.)?[A-Za-z_][\w.-]*)",
    )
    .unwrap();
    let mut tokens = Vec::new();
    let mut rest = expression;
    while !rest.trim().is_empty() {
        let found = token
            .captures(rest)
            .unwrap_or_else(|| panic!("cannot read {rest:?} of {expression:?}"));
        tokens.push(found.get(1).unwrap().as_str());
        rest = &rest[found.get(0).unwrap().end()..];
    }
    let mut parser = Parser {
        tokens,
        at: 0,
        context,
    };
    let value = parser.or();
    assert_eq!(parser.at, parser.tokens.len(), "{expression:?}");
    value
}

struct Parser<'a> {
    tokens: Vec<&'a str>,
    at: usize,
    context: &'a [(&'a str, Expr)],
}

impl Parser<'_> {
    fn eat(&mut self, token: &str) -> bool {
        let found = self.tokens.get(self.at) == Some(&token);
        self.at += usize::from(found);
        found
    }

    fn or(&mut self) -> Expr {
        let mut left = self.and();
        while self.eat("||") {
            let right = self.and();
            if !left.truthy() {
                left = right;
            }
        }
        left
    }

    fn and(&mut self) -> Expr {
        let mut left = self.equality();
        while self.eat("&&") {
            let right = self.equality();
            if left.truthy() {
                left = right;
            }
        }
        left
    }

    fn equality(&mut self) -> Expr {
        let mut left = self.not();
        loop {
            let equal = if self.eat("==") {
                true
            } else if self.eat("!=") {
                false
            } else {
                return left;
            };
            let right = self.not();
            let same = match (&left, &right) {
                (Expr::Text(a), Expr::Text(b)) => a.eq_ignore_ascii_case(b),
                (Expr::Null, Expr::Text(text)) | (Expr::Text(text), Expr::Null) => text.is_empty(),
                (a, b) => a == b,
            };
            left = Expr::Bool(same == equal);
        }
    }

    fn not(&mut self) -> Expr {
        if self.eat("!") {
            Expr::Bool(!self.not().truthy())
        } else {
            self.primary()
        }
    }

    fn primary(&mut self) -> Expr {
        let token = *self
            .tokens
            .get(self.at)
            .unwrap_or_else(|| panic!("{:?} ends early", self.tokens));
        self.at += 1;
        match token {
            "(" => {
                let value = self.or();
                assert!(self.eat(")"), "unclosed ( in {:?}", self.tokens);
                value
            }
            "true" => Expr::Bool(true),
            "false" => Expr::Bool(false),
            "null" => Expr::Null,
            _ if token.starts_with('\'') => Expr::text(&token[1..token.len() - 1]),
            _ => {
                assert!(
                    token.starts_with(|c: char| c.is_ascii_alphabetic()),
                    "{token:?} in {:?}",
                    self.tokens
                );
                let path;
                let token = if token.starts_with("fromJSON(") {
                    path = token.replace(char::is_whitespace, "");
                    path.as_str()
                } else {
                    token
                };
                self.context
                    .iter()
                    .find(|(path, _)| *path == token)
                    .map_or(Expr::Null, |(_, value)| value.clone())
            }
        }
    }
}

/// The expression of a value that is one `${{ ... }}`.
pub fn expression(value: &yaml_rust2::Yaml) -> &str {
    let text = value.as_str().unwrap();
    text.strip_prefix("${{ ")
        .and_then(|text| text.strip_suffix(" }}"))
        .unwrap_or_else(|| panic!("not one expression: {text:?}"))
}

#[test]
fn from_json_argument_allows_whitespace() {
    let context = [(
        "fromJSON(inputs.check).outputs.verdict",
        Expr::text("CHANGES"),
    )];
    assert_eq!(
        evaluate("fromJSON( inputs.check\t).outputs.verdict", &context),
        Expr::text("CHANGES")
    );
}
