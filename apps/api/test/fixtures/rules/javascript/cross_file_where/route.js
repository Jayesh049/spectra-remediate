// Multi-file NoSQL $where: route passes req.query.threshold into the DAO (NodeGoat e4 shape).
const { AllocationsDAO } = require('./dao');

function AllocationsHandler(db) {
  const allocationsDAO = new AllocationsDAO(db);

  this.displayAllocations = (req, res, next) => {
    const { userId } = req.params;
    const { threshold } = req.query;
    allocationsDAO.getByUserIdAndThreshold(userId, threshold, (err, allocations) => {
      if (err) return next(err);
      res.json(allocations);
    });
  };
}

module.exports = AllocationsHandler;
