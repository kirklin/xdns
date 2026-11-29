//! What a question is answered with.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use crate::wire::{Data, Name, Question, Rcode, Record, Type, ede};

/// Where an answer comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A server gave it just now.
    Server(SocketAddr),
    /// The cache had it.
    Cache,
    /// The cache had it past its time, and no server gave a newer one (RFC 8767).
    Stale,
    /// The hosts entries of the resolver.
    Hosts,
    /// The name is one that standards set apart, and no server was asked.
    Special,
    /// The lookup of the system among the hosts on the link.
    Link,
}

/// The answer to a question: the records, and how the server answered.
///
/// An answer that says the name does not exist, or has no records of the type, is an answer
/// too: [`Answer::exists`] and [`Answer::data`] tell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// What was asked: the name as it was asked of the servers, with the search domain that
    /// led to the answer behind it.
    pub question: Question,
    /// How the server answered: no error, or that the name does not exist.
    pub rcode: Rcode,
    /// The records that answer the question: the aliases from the name that was asked for to
    /// the name that has the records, and those records.
    pub answers: Vec<Record>,
    /// The records that say who is authoritative; in an answer without data, the start of the
    /// zone that says so.
    pub authorities: Vec<Record>,
    /// The records that go with the others.
    pub additionals: Vec<Record>,
    /// The server has checked the signatures of the answer.
    pub authentic: bool,
    /// What the server said about why the answer is what it is (RFC 8914): code and words.
    pub errors: Vec<(u16, String)>,
    /// Where the answer comes from.
    pub source: Source,
}

impl Answer {
    /// An answer without records.
    pub(crate) fn empty(question: Question, rcode: Rcode, source: Source) -> Answer {
        Answer { question, rcode, answers: Vec::new(), authorities: Vec::new(), additionals: Vec::new(), authentic: false, errors: Vec::new(), source }
    }

    /// Whether the name exists: it may still have no records of the type that was asked for.
    pub fn exists(&self) -> bool {
        self.rcode != Rcode::NXDOMAIN
    }

    /// The name the records belong to: the one that was asked for, or the one its aliases
    /// lead to. Where the aliases lead round, the last name before they lead back, which has
    /// no records.
    pub fn name(&self) -> &Name {
        self.way().0.last().expect("a way that starts at the name that was asked for")
    }

    /// The names from the one that was asked for along its aliases to the one the records
    /// belong to, each once, and whether an alias of the last of them leads back to one of
    /// them. Of the aliases of a name, the first in the answer counts.
    pub(crate) fn way(&self) -> (Vec<&Name>, bool) {
        let mut way = vec![&self.question.name];
        if matches!(self.question.kind, Type::CNAME | Type::ANY) {
            return (way, false);
        }
        let mut aliases: HashMap<&Name, &Name> = HashMap::new();
        for record in &self.answers {
            if let Data::Cname(target) = &record.data
                && record.class == self.question.class
            {
                aliases.entry(&record.name).or_insert(target);
            }
        }
        if aliases.is_empty() {
            return (way, false);
        }
        let mut passed: HashSet<&Name> = HashSet::from([&self.question.name]);
        while let Some(next) = aliases.get(way[way.len() - 1]).copied() {
            if !passed.insert(next) {
                return (way, true);
            }
            way.push(next);
        }
        (way, false)
    }

    /// The records of the type that was asked for, at the name the aliases lead to.
    pub fn data(&self) -> impl Iterator<Item = &Record> {
        let (name, kind) = (self.name(), self.question.kind);
        self.answers.iter().filter(move |record| record.name == *name && record.class == self.question.class && (kind == Type::ANY || record.kind() == kind))
    }

    /// Whether the answer has records of the type that was asked for.
    pub fn has_data(&self) -> bool {
        self.data().next().is_some()
    }

    /// The answer as the cache gives it later: the seconds of its records set by `ttl`, and
    /// where it comes from.
    pub(crate) fn kept(&self, source: Source, ttl: impl Fn(u32) -> u32) -> Answer {
        let aged = |records: &[Record]| records.iter().map(|record| Record { ttl: ttl(record.ttl), ..record.clone() }).collect();
        let mut errors = self.errors.clone();
        if source == Source::Stale {
            let code = if self.exists() { ede::STALE_ANSWER } else { ede::STALE_NXDOMAIN_ANSWER };
            errors.push((code, String::new()));
        }
        Answer { answers: aged(&self.answers), authorities: aged(&self.authorities), additionals: aged(&self.additionals), errors, source, ..self.clone() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn a(owner: &str, address: &str) -> Record {
        Record::new(name(owner), 300, Data::A(address.parse().unwrap()))
    }

    fn cname(owner: &str, target: &str) -> Record {
        Record::new(name(owner), 300, Data::Cname(name(target)))
    }

    #[test]
    fn the_data_is_at_the_end_of_the_aliases() {
        let mut answer = Answer::empty(Question::new(name("www.example.com"), Type::A), Rcode::NOERROR, Source::Cache);
        answer.answers = vec![cname("www.example.com", "cdn.example.net"), cname("cdn.example.net", "edge.example.org"), a("edge.example.org", "192.0.2.1"), a("edge.example.org", "192.0.2.2"), a("other.example", "192.0.2.9")];
        assert_eq!(answer.name(), &name("edge.example.org"));
        assert_eq!(answer.data().count(), 2);
        assert!(answer.has_data() && answer.exists());
        // Asked for the alias itself, the alias is the data.
        answer.question.kind = Type::CNAME;
        assert_eq!((answer.name(), answer.data().count()), (&name("www.example.com"), 1));
        answer.question.kind = Type::ANY;
        assert_eq!(answer.data().count(), 1);
    }

    #[test]
    fn aliases_that_lead_round_end() {
        let mut answer = Answer::empty(Question::new(name("a"), Type::A), Rcode::NOERROR, Source::Cache);
        answer.answers = vec![cname("a", "b"), cname("b", "a")];
        assert!(!answer.has_data());
        let missing = Answer::empty(Question::new(name("a"), Type::A), Rcode::NXDOMAIN, Source::Special);
        assert!(!missing.exists() && !missing.has_data());
    }

    #[test]
    fn a_kept_answer_says_that_it_ran_out() {
        let mut answer = Answer::empty(Question::new(name("a"), Type::A), Rcode::NOERROR, Source::Server("192.0.2.53:53".parse().unwrap()));
        answer.answers = vec![a("a", "192.0.2.1")];
        let fresh = answer.kept(Source::Cache, |ttl| ttl - 100);
        assert_eq!((fresh.answers[0].ttl, fresh.source, fresh.errors.len()), (200, Source::Cache, 0));
        let stale = answer.kept(Source::Stale, |_| 30);
        assert_eq!((stale.answers[0].ttl, &stale.errors[..]), (30, &[(ede::STALE_ANSWER, String::new())][..]));
        answer.rcode = Rcode::NXDOMAIN;
        assert_eq!(answer.kept(Source::Stale, |_| 30).errors, [(ede::STALE_NXDOMAIN_ANSWER, String::new())]);
    }
}
