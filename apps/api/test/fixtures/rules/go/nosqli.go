package sample

import (
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

func badWhere(coll *mongo.Collection, expr string) {
	// ruleid: aise.go.nosqli.tainted-filter
	_ = coll.Find(nil, bson.M{"$where": expr})
}

func okEq(coll *mongo.Collection, name string) {
	// ok: aise.go.nosqli.tainted-filter
	_ = coll.Find(nil, bson.M{"name": name})
}
