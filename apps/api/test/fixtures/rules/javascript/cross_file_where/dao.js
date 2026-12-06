// Sink lives here; threshold is only a parameter until a caller seeds it.
const AllocationsDAO = function (db) {
  const allocationsCol = db.collection('allocations');

  this.getByUserIdAndThreshold = (userId, threshold, callback) => {
    const parsedUserId = parseInt(userId);
    const searchCriteria = () => {
      if (threshold) {
        return {
          // ruleid: aise.javascript.nosqli.where-expression
          $where: `this.userId == ${parsedUserId} && this.stocks > '${threshold}'`,
        };
      }
      return { userId: parsedUserId };
    };
    allocationsCol.find(searchCriteria()).toArray(callback);
  };

  // ok: aise.javascript.nosqli.where-expression
  this.fixedWhere = (callback) => {
    allocationsCol.find({ $where: 'this.stocks > 10' }).toArray(callback);
  };
};

module.exports.AllocationsDAO = AllocationsDAO;
