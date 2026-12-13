const { ApolloServer } = require("apollo-server");
module.exports = new ApolloServer({ typeDefs: "type Query { a: String }", resolvers: {}, introspection: true });
