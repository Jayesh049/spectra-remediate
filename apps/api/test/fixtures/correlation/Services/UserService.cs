using System.Collections.Generic;
using Layered.Data;

namespace Layered.Services
{
    public class UserService
    {
        private readonly IUserRepository _repository;

        public UserService(IUserRepository repository) => _repository = repository;

        public IReadOnlyList<User> Search(string name)
        {
            return _repository.FindByName(name);
        }

        public User? Load(int id)
        {
            return _repository.FindById(id);
        }
    }
}
